package legacyauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type AppDescriptor struct {
	Name       string `json:"name"`
	CreatedAt  string `json:"createdAt"`
	Privileged bool   `json:"privileged"`
}
type AppPassword struct {
	AppDescriptor
	Password string `json:"password"`
}

func (AppPassword) String() string   { return "legacyauth.AppPassword[redacted]" }
func (AppPassword) GoString() string { return "legacyauth.AppPassword[redacted]" }
func descriptor(s appRecord) AppDescriptor {
	return AppDescriptor{Name: s.Name, CreatedAt: time.Unix(s.CreatedAt, 0).UTC().Format(time.RFC3339), Privileged: s.Class == classAppPrivileged}
}
func (a *Authority) appMAC(value state, secret string) string {
	key, _ := base64.RawURLEncoding.DecodeString(value.AppMACKey)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("legacyauth.app-password.v1\x00"))
	for _, part := range []string{a.binding.Actor.String(), a.binding.Service.String(), a.binding.RepoPublicKey, secret} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(part)))
		_, _ = mac.Write(length[:])
		_, _ = mac.Write([]byte(part))
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func equalMAC(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func (a *Authority) generateApp(value state, name string, now int64, privileged bool) (appRecord, string, error) {
	used := make([]string, 0, len(value.Apps))
	for _, a := range value.Apps {
		used = append(used, a.ID)
	}
	id, err := a.random(16, used...)
	if err != nil {
		return appRecord{}, "", err
	}
	for range retries {
		raw := make([]byte, 10)
		if _, err = io.ReadFull(a.entropy, raw); err != nil {
			return appRecord{}, "", ErrUnavailable
		}
		bits := strings.ToLower(base32.StdEncoding.EncodeToString(raw))
		secret := bits[:4] + "-" + bits[4:8] + "-" + bits[8:12] + "-" + bits[12:]
		digest := a.appMAC(value, secret)
		collision := bcrypt.CompareHashAndPassword([]byte(value.OwnerVerifier), []byte(secret)) == nil
		for _, old := range value.Apps {
			collision = equalMAC(digest, old.VerifierMAC) || collision
		}
		if !collision {
			return appRecord{ID: id, Name: name, CreatedAt: now, VerifierMAC: digest, Class: appClass(privileged)}, secret, nil
		}
	}
	return appRecord{}, "", ErrUnavailable
}
func (a *Authority) CreateApp(ctx context.Context, ref Reference, name string, privileged bool) (AppPassword, error) {
	if err := a.ready(); err != nil {
		return AppPassword{}, err
	}
	if !validName(name) {
		return AppPassword{}, ErrInvalid
	}
	for range retries {
		old, value, now, err := a.load(ctx, false)
		if err != nil {
			return AppPassword{}, err
		}
		if _, err = liveReference(value, now, ref, NeedOwnerSession); err != nil {
			return AppPassword{}, err
		}
		if len(value.Apps) >= MaxAppPasswords {
			return AppPassword{}, ErrCapacity
		}
		for _, app := range value.Apps {
			if app.Name == name {
				return AppPassword{}, ErrInvalid
			}
		}
		generated, secret, err := a.generateApp(value, name, now, privileged)
		if err != nil {
			return AppPassword{}, err
		}
		value.Apps = append(value.Apps, generated)
		if privileged {
			value.Version = 2
		}
		value.Sessions = prune(value.Sessions, now)
		value.LastTime = now
		if _, err = a.save(ctx, old, value); err == nil {
			return AppPassword{AppDescriptor: descriptor(generated), Password: secret}, nil
		} else if !errors.Is(err, ErrConflict) {
			return AppPassword{}, err
		}
	}
	return AppPassword{}, ErrConflict
}
func (a *Authority) ListApps(ctx context.Context, ref Reference) ([]AppDescriptor, error) {
	if err := a.ready(); err != nil {
		return nil, err
	}
	_, value, now, err := a.load(ctx, false)
	if err != nil {
		return nil, err
	}
	if _, err = liveReference(value, now, ref, NeedAnySession); err != nil {
		return nil, err
	}
	sort.Slice(value.Apps, func(i, j int) bool {
		if value.Apps[i].CreatedAt == value.Apps[j].CreatedAt {
			return value.Apps[i].Name < value.Apps[j].Name
		}
		return value.Apps[i].CreatedAt > value.Apps[j].CreatedAt
	})
	items := make([]AppDescriptor, 0, len(value.Apps))
	for _, app := range value.Apps {
		items = append(items, descriptor(app))
	}
	return items, nil
}
func (a *Authority) RevokeApp(ctx context.Context, ref Reference, name string) error {
	if err := a.ready(); err != nil {
		return err
	}
	if !validName(name) {
		return ErrInvalid
	}
	for range retries {
		old, value, now, err := a.load(ctx, false)
		if err != nil {
			return err
		}
		if _, err = liveReference(value, now, ref, NeedPrivilegedSession); err != nil {
			return err
		}
		id := ""
		apps := make([]appRecord, 0, len(value.Apps))
		for _, app := range value.Apps {
			if app.Name == name {
				id = app.ID
			} else {
				apps = append(apps, app)
			}
		}
		if id == "" {
			return nil
		}
		kept := make([]sessionRecord, 0, len(value.Sessions))
		for _, session := range value.Sessions {
			if session.AppID != id && now < session.RefreshUntil {
				kept = append(kept, session)
			}
		}
		value.Apps = apps
		value.Sessions = kept
		value.LastTime = now
		if _, err = a.save(ctx, old, value); err == nil {
			return nil
		} else if !errors.Is(err, ErrConflict) {
			return err
		}
	}
	return ErrConflict
}
