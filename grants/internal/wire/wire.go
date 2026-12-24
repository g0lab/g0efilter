// Package wire holds the JSON the relay, the approval service and their clients
// exchange. grants/api documents it; changes there and here go together.
package wire

import "time"

// Request status values.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusExpired  = "expired"
	StatusRevoked  = "revoked"
)

// GrantSetType is the JWS typ of a signed GrantSet, so no other object signed
// with the same key can pass for one.
const GrantSetType = "g0efilter-grantset+jwt"

// Request asks for one destination for a number of minutes.
type Request struct {
	// Workload is set by the relay; a local client's value is ignored.
	Workload string `json:"workload,omitempty"`
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Minutes  int    `json:"minutes,omitempty"`
	Reason   string `json:"reason"`
}

// RequestStatus reports where a request stands.
type RequestStatus struct {
	ID       string    `json:"id"`
	Workload string    `json:"workload"`
	Host     string    `json:"host"`
	Port     int       `json:"port"`
	Protocol string    `json:"protocol"`
	Minutes  int       `json:"minutes"`
	Reason   string    `json:"reason,omitempty"`
	Status   string    `json:"status"`
	Created  time.Time `json:"created"`
	GrantID  string    `json:"grantId,omitempty"`
	// Expires is when an approved grant lapses.
	Expires *time.Time `json:"expires,omitempty"`
	// Message is the approver's note on a denial or revocation.
	Message string `json:"message,omitempty"`
	// InForce is set by the relay once the filter has applied the grant.
	InForce bool `json:"inForce,omitempty"`
}

// Terminal reports whether the status can no longer change to approved.
func (s RequestStatus) Terminal() bool {
	return s.Status != StatusPending
}

// Lapsed reports whether an approved grant has reached its expiry.
func (s RequestStatus) Lapsed(now time.Time) bool {
	return s.Status == StatusApproved && s.Expires != nil && !s.Expires.After(now)
}

// Grant is one approved destination.
type Grant struct {
	ID       string    `json:"id"`
	Host     string    `json:"host"`
	Port     int       `json:"port"`
	Protocol string    `json:"protocol"`
	Expires  time.Time `json:"expires"`
	Approver string    `json:"approver"`
	Request  string    `json:"request"`
	// Entry is the policy entry the relay wrote for this grant.
	Entry string `json:"entry,omitempty"`
}

// GrantSet is the signed list of a workload's grants in force, replaced whole
// on every change so a revocation needs no separate message.
type GrantSet struct {
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	IssuedAt int64  `json:"iat"`
	Expiry   int64  `json:"exp"`
	Version  uint64 `json:"ver"`
	// Nonce echoes the fetch it answers, so a recorded set cannot be replayed.
	Nonce  string  `json:"nonce"`
	Grants []Grant `json:"grants"`
}

// GrantList is the relay's answer to a local client listing grants.
type GrantList struct {
	Grants []Grant `json:"grants"`
	// InForce reports that g0efilter has applied the grants file listing them.
	InForce bool `json:"inForce"`
}

// Error is the body of every error response.
type Error struct {
	Error string `json:"error"`
}
