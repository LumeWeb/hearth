package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/boxo/blockstore"
	"github.com/ipfs/go-cid"
	ds "github.com/ipfs/go-datastore"
	car "github.com/ipld/go-car"
	carutil "github.com/ipld/go-car/util"
	"github.com/multiformats/go-multihash"
)

// Signer keeps private keys outside the repository. The public key must
// verify every newly signed commit and every selected stored commit.
type Signer interface {
	PublicKey(context.Context) (atcrypto.PublicKey, error)
	Sign(context.Context, []byte) ([]byte, error)
}

type Repository struct {
	did          syntax.DID
	blocks       Blocks
	authority    Authority
	signer       Signer
	schema       SchemaValidator
	blobObjects  BlobObjects
	blobRegistry BlobRegistry

	blockMu         *sync.Mutex
	blobOpMu        sync.Mutex
	tree            *mst.Tree
	treeHead        cid.Cid
	cacheMu         sync.Mutex
	cacheHead       cid.Cid
	cacheRev        uint64
	cacheIndex      *selectionIndex
	cacheStaleHead  cid.Cid
	cacheStaleIndex *selectionIndex
	limitsMu        sync.RWMutex
	limits          Limits

	blobMu    sync.Mutex
	blobHead  cid.Cid
	blobRev   uint64
	blobIndex *blobIndex
	blobRows  []blobInventoryRow
}

// NewRepository is the trusted low-level coordinator. Policy-gated request
// services and explicit schema validation will guard untrusted writes.
func NewRepository(did syntax.DID, blocks Blocks, authority Authority, signer Signer) (*Repository, error) {
	if _, err := syntax.ParseDID(did.String()); err != nil || blocks == nil || authority == nil || signer == nil {
		return nil, ErrInvalid
	}
	repo := &Repository{did: did, blocks: blocks, authority: authority, signer: signer, limits: defaultLimits(), blockMu: sharedBlockLock(blocks)}
	return repo, nil
}

// Prime warms read indexes from an already accepted head. It is optional:
// NewRepository deliberately does not scan authority state, so opening a
// repository is constant-time and can be cancelled. Call Prime from startup
// code that wants warm getBlocks/getBlob reads and can afford one full scan.
//
// Prime takes the shared blockstore mutex for the duration. It returns
// ErrNotFound when the account has no accepted head, and otherwise reads the
// current MST nodes and every record block to build the selection and blob
// indexes. Cancellation is checked by the underlying reads.
func (r *Repository) Prime(ctx context.Context) error {
	if r == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.blockMu.Lock()
	defer r.blockMu.Unlock()
	current, err := r.authority.Current(ctx)
	if err != nil {
		return err
	}
	if current.DID != r.did || !validSnapshotShape(current) {
		return ErrInvalid
	}
	if _, _, err = r.verifiedCommit(ctx, current); err != nil {
		return err
	}
	if _, err = r.currentSelection(ctx, current); err != nil {
		return err
	}
	index, err := r.buildBlobIndex(ctx, current)
	if err != nil {
		return err
	}
	r.storeBlobIndex(current.Head.Commit, current.Head.Rev.Integer(), index)
	if _, err = r.blobReferenceRows(ctx, current); err != nil {
		return err
	}
	tree, err := mst.LoadTreeFromMap(current.Records)
	if err != nil {
		return err
	}
	r.tree = tree
	r.treeHead = current.Head.Commit
	return ctx.Err()
}

type blockLockKey struct {
	typ reflect.Type
	ptr uintptr
}

var blockLocks sync.Map

// sharedBlockLock serializes mutations that can stage or delete content-
// addressed blocks. A PDS commonly shares one blockstore across actors; two
// actors can produce the same CID, so per-repository locking cannot prevent a
// failed attempt in one repository from deleting a block another accepted.
func sharedBlockLock(blocks Blocks) *sync.Mutex {
	value := reflect.ValueOf(blocks)
	if !value.IsValid() {
		return &sync.Mutex{}
	}
	switch value.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Chan, reflect.Func, reflect.Slice, reflect.UnsafePointer:
		key := blockLockKey{typ: value.Type(), ptr: value.Pointer()}
		lock, _ := blockLocks.LoadOrStore(key, &sync.Mutex{})
		return lock.(*sync.Mutex)
	default:
		return &sync.Mutex{}
	}
}

func blockCID(raw []byte) (cid.Cid, error) {
	return cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(raw)
}

// treeBlocks uses Indigo's protocol MST, but keeps each new block in a
// temporary store until the complete selected root has been computed.
func treeBlocks(ctx context.Context, records map[string]cid.Cid) (cid.Cid, map[string][]byte, error) {
	if records == nil {
		records = map[string]cid.Cid{}
	}
	tree, err := mst.LoadTreeFromMap(records)
	if err != nil {
		return cid.Undef, nil, err
	}
	return writeTreeBlocks(ctx, tree)
}

func (r *Repository) treeFor(ctx context.Context, current Snapshot) (*mst.Tree, error) {
	if r.tree != nil && r.treeHead.Equals(current.Head.Commit) {
		return r.tree, nil
	}
	var tree *mst.Tree
	var err error
	if current.Records == nil {
		tree, err = mst.LoadTreeFromStore(ctx, repositoryBlockSource{repo: r}, current.Head.Data)
	} else {
		tree, err = mst.LoadTreeFromMap(current.Records)
	}
	if err != nil {
		return nil, err
	}
	r.tree = tree
	r.treeHead = current.Head.Commit
	return tree, nil
}

func writeTreeBlocks(ctx context.Context, tree *mst.Tree) (cid.Cid, map[string][]byte, error) {
	staging := blockstore.NewBlockstore(ds.NewMapDatastore())
	root, err := tree.WriteDiffBlocks(ctx, staging)
	if err != nil {
		return cid.Undef, nil, err
	}
	ids, err := staging.AllKeysChan(ctx)
	if err != nil {
		return cid.Undef, nil, err
	}
	bytesByCID := make(map[string][]byte)
	for id := range ids {
		block, err := staging.Get(ctx, id)
		if err != nil {
			return cid.Undef, nil, err
		}
		raw := block.RawData()
		stored, err := id.Prefix().Sum(raw)
		if err != nil || !stored.Equals(id) {
			return cid.Undef, nil, fmt.Errorf("%w: staging block CID mismatch", ErrInvalid)
		}
		// Indigo's temporary blockstore may key encoded MST nodes as raw;
		// repository links require the DAG-CBOR CID of those same bytes.
		node, err := blockCID(raw)
		if err != nil {
			return cid.Undef, nil, err
		}
		bytesByCID[node.String()] = bytes.Clone(raw)
	}
	return *root, bytesByCID, ctx.Err()
}

func (r *Repository) sign(ctx context.Context, root cid.Cid, rev syntax.TID) (Head, []byte, error) {
	commit := indigorepo.Commit{DID: r.did.String(), Version: 3, Data: root, Rev: rev.String()}
	unsigned, err := commit.UnsignedBytes()
	if err != nil {
		return Head{}, nil, err
	}
	commit.Sig, err = r.signer.Sign(ctx, unsigned)
	if err != nil {
		return Head{}, nil, err
	}
	public, err := r.signer.PublicKey(ctx)
	if err != nil {
		return Head{}, nil, err
	}
	if err = commit.VerifySignature(public); err != nil {
		return Head{}, nil, fmt.Errorf("%w: signer mismatch", ErrInvalid)
	}
	var out bytes.Buffer
	if err = commit.MarshalCBOR(&out); err != nil {
		return Head{}, nil, err
	}
	id, err := blockCID(out.Bytes())
	return Head{Commit: id, Data: root, Rev: rev}, out.Bytes(), err
}

// Prepared genesis must be an actor-authority transaction, not a visible
// active genesis followed by an interruptible deactivation.
type PreparedGenesisAcceptor interface {
	AcceptPrepared(context.Context, Snapshot, Intent, RequestToken) error
	Status(context.Context) (AccountPhase, error)
}

func (r *Repository) InitializePrepared(ctx context.Context, rev syntax.TID) (Snapshot, error) {
	if r == nil {
		return Snapshot{}, ErrInvalid
	}
	owner, ok := r.authority.(PreparedGenesisAcceptor)
	if !ok {
		return Snapshot{}, ErrInvalid
	}
	return r.initialize(ctx, rev, owner)
}

// Initialize accepts genesis only after all its immutable bytes are available.
// Identical retries return their original signed snapshot, even after later
// commits; competing genesis revisions are refused by the actor authority.
func (r *Repository) Initialize(ctx context.Context, rev syntax.TID) (Snapshot, error) {
	return r.initialize(ctx, rev, nil)
}
func (r *Repository) initialize(ctx context.Context, rev syntax.TID, prepared PreparedGenesisAcceptor) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if r == nil {
		return Snapshot{}, ErrInvalid
	}
	r.blockMu.Lock()
	defer r.blockMu.Unlock()
	if _, err := syntax.ParseTID(rev.String()); err != nil {
		return Snapshot{}, ErrInvalid
	}
	name := "genesis:"
	seed := r.did.String() + ":" + rev.String()
	if prepared != nil {
		name = "prepare-genesis:"
		seed += ":prepared"
	}
	token := RequestToken{ID: name + rev.String(), Hash: sha256.Sum256([]byte(seed))}
	prior, err := r.authority.Accepted(ctx, token.ID)
	if err == nil {
		if prior.Token != token || prior.Snapshot.DID != r.did {
			return Snapshot{}, ErrConflict
		}
		if prior.Snapshot.DID != r.did || !validHeadShape(prior.Snapshot) || len(prior.Snapshot.Records) != 0 {
			return Snapshot{}, ErrConflict
		}
		if _, _, err = r.verifiedCommit(ctx, prior.Snapshot); err != nil {
			return Snapshot{}, err
		}
		return prior.Snapshot.clone(), nil
	}
	if !errors.Is(err, ErrNotFound) {
		return Snapshot{}, err
	}
	next := Snapshot{DID: r.did, Records: map[string]cid.Cid{}}
	root, nodes, err := treeBlocks(ctx, next.Records)
	if err != nil {
		return Snapshot{}, fmt.Errorf("genesis tree: %w", err)
	}
	head, signed, err := r.sign(ctx, root, rev)
	if err != nil {
		return Snapshot{}, fmt.Errorf("genesis signature: %w", err)
	}
	tracker := &staging{repo: r}
	committed := false
	defer func() {
		if !committed {
			tracker.cleanup(context.WithoutCancel(ctx))
		}
	}()
	for _, id := range slices.Sorted(maps.Keys(nodes)) {
		cidValue, err := cid.Decode(id)
		if err != nil {
			return Snapshot{}, err
		}
		if err = tracker.put(ctx, cidValue, nodes[id]); err != nil {
			return Snapshot{}, fmt.Errorf("genesis node: %w", err)
		}
	}
	if err = tracker.put(ctx, head.Commit, signed); err != nil {
		return Snapshot{}, fmt.Errorf("genesis commit block: %w", err)
	}
	next.Head = head
	intent, err := r.prepareEventFrom(ctx, next, Intent{Commit: head.Commit}, tracker)
	if err != nil {
		return Snapshot{}, err
	}
	if err = ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if prepared != nil {
		err = prepared.AcceptPrepared(ctx, next, intent, token)
	} else {
		err = r.authority.Accept(ctx, cid.Undef, next, intent, token)
	}
	if err != nil {
		_, lookupErr := r.authority.Accepted(context.WithoutCancel(ctx), token.ID)
		if lookupErr == nil {
			committed = true
			if flushErr := tracker.flush(context.WithoutCancel(ctx)); flushErr == nil {
				r.resetBlobIndex(next.Head.Commit, next.Head.Rev.Integer())
				r.setSelectionIndex(next, nodes)
			}
		} else if !errors.Is(lookupErr, ErrNotFound) {
			committed = true
			r.invalidateSelection()
			if flushErr := tracker.flush(context.WithoutCancel(ctx)); flushErr != nil {
				return Snapshot{}, errors.Join(fmt.Errorf("genesis acceptance: %w", err), flushErr)
			}
		}
		return Snapshot{}, fmt.Errorf("genesis acceptance: %w", err)
	}
	committed = true
	if err = tracker.flush(context.WithoutCancel(ctx)); err != nil {
		return Snapshot{}, err
	}
	r.resetBlobIndex(next.Head.Commit, next.Head.Rev.Integer())
	r.setSelectionIndex(next, nodes)
	return next.clone(), nil
}

func (r *Repository) Head(ctx context.Context) (Head, error) {
	if r == nil {
		return Head{}, ErrInvalid
	}
	current, err := r.authority.Current(ctx)
	if err != nil {
		return Head{}, err
	}
	if current.DID != r.did {
		return Head{}, ErrConflict
	}
	return current.Head, nil
}

func (r *Repository) Export(ctx context.Context) ([]byte, error) {
	if r == nil {
		return nil, ErrInvalid
	}
	current, err := r.currentSigned(ctx)
	if err != nil {
		return nil, err
	}
	return r.exportSnapshot(ctx, current)
}

func (r *Repository) exportSnapshot(ctx context.Context, selected Snapshot) ([]byte, error) {
	if selected.DID != r.did || !validSnapshotShape(selected) {
		return nil, ErrConflict
	}
	_, signed, err := r.verifiedCommit(ctx, selected)
	if err != nil {
		return nil, err
	}
	image, err := r.loadTreeImage(ctx, selected.Head.Data, selected.Records, true)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err = car.WriteHeader(&car.CarHeader{Version: 1, Roots: []cid.Cid{selected.Head.Commit}}, &out); err != nil {
		return nil, err
	}
	appendBlock := func(id cid.Cid, data []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if out.Len()+len(id.Bytes())+len(data)+16 > r.maxExportBytes() {
			return ErrTooLarge
		}
		return carutil.LdWrite(&out, id.Bytes(), data)
	}
	if err = appendBlock(selected.Head.Commit, signed); err != nil {
		return nil, err
	}
	for _, block := range sortedImageBlocks(image) {
		data := block.raw
		if data == nil {
			data, err = r.checkedBlock(ctx, block.id)
			if err != nil {
				return nil, err
			}
		}
		if err = appendBlock(block.id, data); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), ctx.Err()
}

// exportSelected is the write-path name for a verified full export. Reads use
// exportSnapshot directly or a path proof.
func (r *Repository) exportSelected(ctx context.Context, selected Snapshot) ([]byte, error) {
	return r.exportSnapshot(ctx, selected)
}

type staging struct {
	repo    *Repository
	ids     []cid.Cid
	overlay map[cid.Cid][]byte
}

func (s *staging) deletable() bool {
	_, canHave := s.repo.blocks.(BlockHaver)
	_, canDelete := s.repo.blocks.(BlockDeleter)
	return canHave && canDelete
}

func (s *staging) put(ctx context.Context, id cid.Cid, raw []byte) error {
	if !s.deletable() {
		// A store without deletion cannot undo a failed staging pass. Keep new
		// bytes private until acceptance so a refusal writes nothing.
		if s.overlay == nil {
			s.overlay = make(map[cid.Cid][]byte)
		}
		s.overlay[id] = bytes.Clone(raw)
		return nil
	}
	if haver, ok := s.repo.blocks.(BlockHaver); ok {
		exists, err := haver.Has(ctx, id)
		if err != nil {
			return err
		}
		if exists {
			return nil
		}
	}
	if err := s.repo.blocks.Put(ctx, id, raw); err != nil {
		return err
	}
	s.ids = append(s.ids, id)
	return nil
}

func (s *staging) get(ctx context.Context, id cid.Cid) ([]byte, error) {
	if raw, ok := s.overlay[id]; ok {
		return raw, nil
	}
	return s.repo.checkedBlock(ctx, id)
}

// flush promotes an overlay after successful acceptance. A store with no
// deletion capability therefore never retains bytes from a refused write.
func (s *staging) flush(ctx context.Context) error {
	for id, raw := range s.overlay {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.repo.blocks.Put(ctx, id, raw); err != nil {
			return err
		}
	}
	s.overlay = nil
	return nil
}

func (s *staging) cleanup(ctx context.Context) {
	_, canHave := s.repo.blocks.(BlockHaver)
	deleter, canDelete := s.repo.blocks.(BlockDeleter)
	if !canHave || !canDelete {
		return
	}
	for _, id := range s.ids {
		_ = deleter.Delete(ctx, id)
	}
}

func (r *Repository) checkedBlock(ctx context.Context, id cid.Cid) ([]byte, error) {
	data, err := r.blocks.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	actual, err := id.Prefix().Sum(data)
	if err != nil || !actual.Equals(id) {
		return nil, ErrInvalid
	}
	return data, nil
}
