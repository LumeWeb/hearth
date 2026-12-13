package core

import "context"

// Account phase is stored with the accepted head by the actor authority, not
// by credentials or immutable blocks. Transitions and Accept must serialize.
type AccountPhase string

const (
	AccountActive      AccountPhase = "active"
	AccountDeactivated AccountPhase = "deactivated"
	AccountPrepared    AccountPhase = "prepared"
)

// An implementation must refuse normal writes once a transition has accepted
// deactivation, inside the same conditional transaction as its head CAS.
type ActorLifecycle interface {
	Status(context.Context) (AccountPhase, error)
	Transition(context.Context, AccountPhase, AccountPhase) error
}
