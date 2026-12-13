// Package core owns the single-actor repository engine: signed commits, record
// mutation and reads, actor acceptance, blob lifecycle, imports, events, and
// the protocol limits enforced by those operations.
//
// A host supplies the immutable block store, actor authority, signer, and
// schema policy. Core does not choose a database, listener, or key store.
package core
