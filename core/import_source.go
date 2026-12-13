package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/boxo/blockstore"
	"github.com/ipfs/go-cid"
	ds "github.com/ipfs/go-datastore"
	car "github.com/ipld/go-car"
	"github.com/multiformats/go-multihash"
)

const (
	importMaxBlocks  = 50000
	importMaxRecords = absoluteMaxRecords
	importMaxDepth   = 128
	importMaxBlock   = 1 << 20
)

type importSourceInput struct {
	DID           syntax.DID
	CAR           io.Reader
	ContentLength int64
	Trust         func(context.Context, Head, []byte) (atcrypto.PublicKey, error)
}
type validatedSource struct {
	Head     Head
	Records  map[string]cid.Cid
	Blocks   map[cid.Cid][]byte
	Nodes    map[cid.Cid]bool
	Commit   []byte
	Key      atcrypto.PublicKey
	WireHash [32]byte
}

func validImportCID(id cid.Cid, raw bool) bool {
	if !id.Defined() {
		return false
	}
	prefix := id.Prefix()
	return prefix.Version == 1 && prefix.MhType == multihash.SHA2_256 && prefix.MhLength == 32 && (prefix.Codec == cid.DagCBOR || raw && prefix.Codec == cid.Raw)
}

type countingReader struct {
	r   io.Reader
	n   int64
	max int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.max {
		return n, ErrTooLarge
	}
	return n, err
}

func readSection(r *bufio.Reader, limit int) ([]byte, error) {
	prefix := make([]byte, 0, binary.MaxVarintLen64)
	for i := 0; i < binary.MaxVarintLen64; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		prefix = append(prefix, b)
		if b < 0x80 {
			break
		}
		if i == binary.MaxVarintLen64-1 {
			return nil, ErrInvalid
		}
	}
	length, n := binary.Uvarint(prefix)
	if n <= 0 || n != len(prefix) || length == 0 || length > uint64(limit) {
		return nil, ErrInvalid
	}
	var encoded [binary.MaxVarintLen64]byte
	size := binary.PutUvarint(encoded[:], length)
	if !bytes.Equal(prefix, encoded[:size]) {
		return nil, ErrInvalid
	}
	raw := make([]byte, len(prefix)+int(length))
	copy(raw, prefix)
	if _, err := io.ReadFull(r, raw[len(prefix):]); err != nil {
		return nil, ErrInvalid
	}
	return raw, nil
}

// parseSourceCARStream reads a bounded CAR without retaining the wire bytes.
// It still indexes the blocks needed to validate reachability.
func parseSourceCARStream(ctx context.Context, in io.Reader, maxWire int) (cid.Cid, map[cid.Cid][]byte, [32]byte, int64, error) {
	counter := &countingReader{r: io.LimitReader(in, int64(maxWire)+1), max: int64(maxWire)}
	hasher := sha256.New()
	reader := bufio.NewReader(io.TeeReader(counter, hasher))
	headerRaw, err := readSection(reader, 4096)
	if err != nil {
		return cid.Undef, nil, [32]byte{}, 0, ErrInvalid
	}
	header, err := car.ReadHeader(bufio.NewReader(bytes.NewReader(headerRaw)))
	if err != nil || header.Version != 1 || len(header.Roots) != 1 || !validImportCID(header.Roots[0], false) {
		return cid.Undef, nil, [32]byte{}, 0, ErrInvalid
	}
	var canonical bytes.Buffer
	if err = car.WriteHeader(header, &canonical); err != nil || !bytes.Equal(canonical.Bytes(), headerRaw) {
		return cid.Undef, nil, [32]byte{}, 0, ErrInvalid
	}
	blocks := make(map[cid.Cid][]byte)
	for section := 0; ; section++ {
		if err = ctx.Err(); err != nil {
			return cid.Undef, nil, [32]byte{}, 0, err
		}
		sectionRaw, readErr := readSection(reader, importMaxBlock+128)
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil || section >= importMaxBlocks {
			return cid.Undef, nil, [32]byte{}, 0, ErrTooLarge
		}
		_, prefixLen := binary.Uvarint(sectionRaw)
		if prefixLen <= 0 || prefixLen >= len(sectionRaw) {
			return cid.Undef, nil, [32]byte{}, 0, ErrInvalid
		}
		payload := sectionRaw[prefixLen:]
		n, id, err := cid.CidFromBytes(payload)
		if err != nil || !validImportCID(id, true) || n >= len(payload) {
			return cid.Undef, nil, [32]byte{}, 0, ErrInvalid
		}
		content := payload[n:]
		if len(content) > importMaxBlock || checkedCARBlock(id, content) != nil {
			return cid.Undef, nil, [32]byte{}, 0, ErrInvalid
		}
		if prior, found := blocks[id]; found && !bytes.Equal(prior, content) {
			return cid.Undef, nil, [32]byte{}, 0, ErrInvalid
		}
		blocks[id] = bytes.Clone(content)
	}
	if _, err = reader.ReadByte(); !errors.Is(err, io.EOF) {
		return cid.Undef, nil, [32]byte{}, 0, ErrInvalid
	}
	var hash [32]byte
	copy(hash[:], hasher.Sum(nil))
	return header.Roots[0], blocks, hash, counter.n, nil
}

// reachableSource fetches only selected nodes/records. Unused history in the
// bounded source CAR never becomes publicly reachable by the destination.
type reachableSource struct {
	ctx            context.Context
	wire, selected map[cid.Cid][]byte
	fallback       Blocks
	bytes          int64
	maxWire        int
	nodes          map[cid.Cid]bool
}

func (s *reachableSource) get(id cid.Cid) ([]byte, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if !validImportCID(id, false) {
		return nil, ErrInvalid
	}
	if data, found := s.selected[id]; found {
		return data, nil
	}
	if len(s.selected) >= importMaxBlocks {
		return nil, ErrTooLarge
	}
	data, found := s.wire[id]
	if !found {
		if s.fallback == nil {
			return nil, ErrInvalid
		}
		var err error
		data, err = s.fallback.Get(s.ctx, id)
		if errors.Is(err, ErrNotFound) {
			return nil, ErrInvalid
		}
		if err != nil {
			return nil, err
		}
	}
	if len(data) == 0 || len(data) > importMaxBlock || int64(len(data)) > int64(s.maxWire)-s.bytes {
		return nil, ErrTooLarge
	}
	if checkedCARBlock(id, data) != nil {
		return nil, ErrInvalid
	}
	s.bytes += int64(len(data))
	s.selected[id] = bytes.Clone(data)
	return s.selected[id], nil
}

type sourceWork struct {
	id    cid.Cid
	path  string
	depth int
}

func (s *reachableSource) records(root cid.Cid) (map[string]cid.Cid, error) {
	pending := []sourceWork{{id: root}}
	visited := map[cid.Cid]bool{}
	records := map[string]cid.Cid{}
	declared := map[cid.Cid]BlobRef{}
	last := ""
	steps := 0
	for len(pending) > 0 {
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}
		steps++
		if steps > importMaxBlocks*2+importMaxRecords {
			return nil, ErrTooLarge
		}
		item := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		data, err := s.get(item.id)
		if err != nil {
			return nil, err
		}
		if item.path != "" {
			if item.path <= last || len(records) >= importMaxRecords {
				return nil, ErrInvalid
			}
			last = item.path
			collection, _, err := syntax.ParseRepoPath(item.path)
			if err != nil {
				return nil, ErrInvalid
			}
			record, err := atdata.UnmarshalCBOR(data)
			if err != nil || record["$type"] != collection.String() {
				return nil, ErrInvalid
			}
			encoded, err := atdata.MarshalCBOR(record)
			if err != nil || !bytes.Equal(encoded, data) {
				return nil, ErrInvalid
			}
			raw, err := json.Marshal(record)
			if err != nil || CheckObjectJSON(raw, 32) != nil {
				return nil, ErrInvalid
			}
			refs, err := extractBlobRefs(record)
			if err != nil {
				return nil, err
			}
			for _, ref := range refs {
				if prior, found := declared[ref.CID]; found && prior != ref {
					return nil, ErrInvalid
				}
				declared[ref.CID] = ref
			}
			records[item.path] = item.id
			continue
		}
		if item.depth > importMaxDepth || visited[item.id] {
			return nil, ErrInvalid
		}
		visited[item.id] = true
		s.nodes[item.id] = true
		var node mst.NodeData
		reader := bytes.NewReader(data)
		if err = node.UnmarshalCBOR(reader); err != nil || reader.Len() != 0 || len(node.Entries) > importMaxRecords {
			return nil, ErrInvalid
		}
		var canonical bytes.Buffer
		if err = node.MarshalCBOR(&canonical); err != nil || !bytes.Equal(canonical.Bytes(), data) {
			return nil, ErrInvalid
		}
		paths := make([]string, len(node.Entries))
		previous := []byte(nil)
		for i, entry := range node.Entries {
			if entry.PrefixLen < 0 || entry.PrefixLen > int64(len(previous)) || len(entry.KeySuffix) == 0 || !validImportCID(entry.Value, false) {
				return nil, ErrInvalid
			}
			path := append(bytes.Clone(previous[:entry.PrefixLen]), entry.KeySuffix...)
			if len(previous) > 0 && bytes.Compare(path, previous) <= 0 {
				return nil, ErrInvalid
			}
			paths[i] = string(path)
			previous = path
		}
		if len(pending)+len(node.Entries)*2 > importMaxBlocks*2 {
			return nil, ErrTooLarge
		}
		for i := len(node.Entries) - 1; i >= 0; i-- {
			entry := node.Entries[i]
			if entry.Right != nil {
				if !validImportCID(*entry.Right, false) {
					return nil, ErrInvalid
				}
				pending = append(pending, sourceWork{id: *entry.Right, depth: item.depth + 1})
			}
			pending = append(pending, sourceWork{id: entry.Value, path: paths[i]})
		}
		if node.Left != nil {
			if !validImportCID(*node.Left, false) {
				return nil, ErrInvalid
			}
			pending = append(pending, sourceWork{id: *node.Left, depth: item.depth + 1})
		}
	}
	tree, err := mst.LoadTreeFromMap(records)
	if err != nil {
		return nil, ErrInvalid
	}
	staging := blockstore.NewBlockstore(ds.NewMapDatastore())
	rebuilt, err := tree.WriteDiffBlocks(s.ctx, staging)
	if err != nil || !rebuilt.Equals(root) {
		return nil, ErrInvalid
	}
	return records, nil
}
func validateImportSource(ctx context.Context, in importSourceInput, fallback Blocks, maxWire int) (validatedSource, error) {
	if err := ctx.Err(); err != nil {
		return validatedSource{}, err
	}
	if _, err := syntax.ParseDID(in.DID.String()); err != nil || in.CAR == nil || in.Trust == nil || in.ContentLength == 0 || in.ContentLength < -1 {
		return validatedSource{}, ErrInvalid
	}
	if maxWire <= 0 {
		maxWire = DefaultMaxImportBytes
	}
	if in.ContentLength > int64(maxWire) {
		return validatedSource{}, ErrTooLarge
	}
	root, wire, wireHash, total, err := parseSourceCARStream(ctx, in.CAR, maxWire)
	if err != nil {
		return validatedSource{}, err
	}
	if in.ContentLength >= 0 && total != in.ContentLength {
		return validatedSource{}, ErrInvalid
	}
	selected := &reachableSource{ctx: ctx, wire: wire, selected: map[cid.Cid][]byte{}, fallback: fallback, maxWire: maxWire, nodes: map[cid.Cid]bool{}}
	commitBytes, err := selected.get(root)
	if err != nil {
		return validatedSource{}, err
	}
	var signed indigorepo.Commit
	reader := bytes.NewReader(commitBytes)
	if err = signed.UnmarshalCBOR(reader); err != nil || reader.Len() != 0 || signed.VerifyStructure() != nil || signed.DID != in.DID.String() || !validImportCID(signed.Data, false) {
		return validatedSource{}, ErrInvalid
	}
	var canonical bytes.Buffer
	if err = signed.MarshalCBOR(&canonical); err != nil || !bytes.Equal(commitBytes, canonical.Bytes()) {
		return validatedSource{}, ErrInvalid
	}
	head := Head{Commit: root, Data: signed.Data, Rev: syntax.TID(signed.Rev)}
	if _, err = syntax.ParseTID(head.Rev.String()); err != nil {
		return validatedSource{}, ErrInvalid
	}
	trusted, err := in.Trust(ctx, head, bytes.Clone(commitBytes))
	if err != nil {
		return validatedSource{}, err
	}
	if trusted == nil {
		return validatedSource{}, ErrDenied
	}
	if err = signed.VerifySignature(trusted); err != nil {
		return validatedSource{}, ErrInvalid
	}
	records, err := selected.records(head.Data)
	if err != nil {
		return validatedSource{}, err
	}
	return validatedSource{Head: head, Records: records, Blocks: selected.selected, Nodes: selected.nodes, Commit: bytes.Clone(commitBytes), Key: trusted, WireHash: wireHash}, ctx.Err()
}
