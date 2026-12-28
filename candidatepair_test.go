// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func hostCandidate() *CandidateHost {
	return &CandidateHost{candidateBase: candidateBase{candidateType: CandidateTypeHost, component: ComponentRTP}}
}

func prflxCandidate() *CandidatePeerReflexive {
	return &CandidatePeerReflexive{candidateBase: candidateBase{candidateType: CandidateTypePeerReflexive, component: ComponentRTP}}
}

func srflxCandidate() *CandidateServerReflexive {
	return &CandidateServerReflexive{candidateBase: candidateBase{candidateType: CandidateTypeServerReflexive, component: ComponentRTP}}
}

func relayCandidate() *CandidateRelay {
	return &CandidateRelay{candidateBase: candidateBase{candidateType: CandidateTypeRelay, component: ComponentRTP, relayLocalPreference: relayProtocolPreference(udp)}}
}

// The host rank contributes to every pair, even when the relay has the lower priority.
func TestCandidatePairPriority(t *testing.T) {
	for _, test := range []struct {
		Pair         *CandidatePair
		WantPriority uint64
	}{
		{Pair: newCandidatePair(hostCandidate(), hostCandidate(), false), WantPriority: 0x7E7F1EFF_7E7F1EFF},
		{Pair: newCandidatePair(hostCandidate(), hostCandidate(), true), WantPriority: 0x7E7F1EFF_7E7F1EFF},
		{Pair: newCandidatePair(hostCandidate(), prflxCandidate(), true), WantPriority: 0x6E7F1EFF_8E7F1F00},
		{Pair: newCandidatePair(hostCandidate(), prflxCandidate(), false), WantPriority: 0x6E7F1EFF_8E7F1EFF},
		{Pair: newCandidatePair(hostCandidate(), srflxCandidate(), true), WantPriority: 0x647F1EFF_987F1F00},
		{Pair: newCandidatePair(hostCandidate(), srflxCandidate(), false), WantPriority: 0x647F1EFF_987F1EFF},
		{Pair: newCandidatePair(hostCandidate(), relayCandidate(), true), WantPriority: 0x007F1EFF_FC7F1F00},
		{Pair: newCandidatePair(hostCandidate(), relayCandidate(), false), WantPriority: 0x007F1EFF_FC7F1EFF},
	} {
		require.Equal(t, test.WantPriority, test.Pair.priority())
	}
}

func TestCandidatePairEquality(t *testing.T) {
	pairA := newCandidatePair(hostCandidate(), srflxCandidate(), true)
	pairB := newCandidatePair(hostCandidate(), srflxCandidate(), false)

	require.True(t, pairA.equal(pairB))
}

func TestNilCandidatePairString(t *testing.T) {
	var nilCandidatePair *CandidatePair
	require.Equal(t, nilCandidatePair.String(), "")
}

func TestCandidatePairState_String(t *testing.T) {
	tests := []struct {
		name string
		in   CandidatePairState
		want string
	}{
		{"waiting", CandidatePairStateWaiting, "waiting"},
		{"in-progress", CandidatePairStateInProgress, "in-progress"},
		{"failed", CandidatePairStateFailed, "failed"},
		{"succeeded", CandidatePairStateSucceeded, "succeeded"},
		{"unknown", CandidatePairState(255), "Unknown candidate pair state"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.in.String())
		})
	}
}

func TestCandidatePairEqual_NilCases(t *testing.T) {
	// both nil -> true
	var a *CandidatePair
	var b *CandidatePair
	require.True(t, a.equal(b), "both nil pairs should be equal")

	// left non-nil, right nil -> false
	a = newCandidatePair(hostCandidate(), srflxCandidate(), true)
	require.False(t, a.equal(nil), "non-nil vs nil should be false")

	// left nil, right non-nil -> false
	require.False(t, (*CandidatePair)(nil).equal(a), "nil vs non-nil should be false")
}

func TestCandidatePair_TimeGetters_DefaultZero(t *testing.T) {
	p := newCandidatePair(hostCandidate(), srflxCandidate(), true)

	require.True(t, p.FirstRequestSentAt().IsZero(), "FirstRequestSentAt should be zero by default")
	require.True(t, p.LastRequestSentAt().IsZero(), "LastRequestSentAt should be zero by default")
	require.True(t, p.FirstResponseReceivedAt().IsZero(), "FirstResponseReceivedAt should be zero by default")
	require.True(t, p.LastResponseReceivedAt().IsZero(), "LastResponseReceivedAt should be zero by default")
	require.True(t, p.FirstRequestReceivedAt().IsZero(), "FirstRequestReceivedAt should be zero by default")
	require.True(t, p.LastRequestReceivedAt().IsZero(), "LastRequestReceivedAt should be zero by default")
}

func TestCandidatePair_ID(t *testing.T) {
	pair := newCandidatePair(hostCandidate(), srflxCandidate(), true)

	// Default ID should be 0
	require.Equal(t, uint64(0), pair.ID())

	// Set ID
	pair.id = 42
	require.Equal(t, uint64(42), pair.ID())
}

func TestCandidatePairPacketTimestamps(t *testing.T) {
	pair := newCandidatePair(hostCandidate(), hostCandidate(), false)

	require.Zero(t, pair.LastPacketSentAt())
	require.Zero(t, pair.LastPacketReceivedAt())

	now := time.Now()
	pair.UpdatePacketSent(1)
	pair.UpdatePacketReceived(1)

	require.WithinDuration(t, now, pair.LastPacketSentAt(), 10*time.Millisecond)
	require.WithinDuration(t, now, pair.LastPacketReceivedAt(), 10*time.Millisecond)
}
