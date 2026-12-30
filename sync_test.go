// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25 && !js

package ice

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v5"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/vnet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type consentPacketConn struct {
	localCandidatePacketConn
	incoming chan []byte
	closed   chan struct{}
	remote   net.Addr
}

func (c *consentPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	select {
	case packet := <-c.incoming:
		return copy(buf, packet), c.remote, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *consentPacketConn) Close() error {
	close(c.closed)

	return c.localCandidatePacketConn.Close()
}

// Any inbound STUN message that revokes consent on the selected pair fails the
// connection and closes the candidate whose receive loop delivered the message.
func TestInboundSTUNClosesReceivingCandidate(t *testing.T) {
	expireConsent := func(agent *Agent) {
		agent.getSelectedPair().lastResponseReceivedAt.Store(time.Now().Add(-consentFreshnessTimeout))
	}
	for _, tc := range []struct {
		name string
		// message runs on the agent loop and returns the message that revokes consent.
		message func(agent *Agent, bindingRequest func() *stun.Message) *stun.Message
	}{
		{"request after consent expired", func(agent *Agent, bindingRequest func() *stun.Message) *stun.Message {
			expireConsent(agent)

			return bindingRequest()
		}},
		{"success response after consent expired", func(agent *Agent, _ func() *stun.Message) *stun.Message {
			expireConsent(agent)

			return stun.MustBuild(stun.BindingSuccess, stun.TransactionID,
				stun.NewShortTermIntegrity(testRemotePwd), stun.Fingerprint)
		}},
		{"forbidden response", func(agent *Agent, _ func() *stun.Message) *stun.Message {
			pair := agent.getSelectedPair()
			ping := stun.MustBuild(stun.BindingRequest, stun.TransactionID)
			agent.sendBindingRequest(ping, pair.Local, pair.Remote)

			return stun.MustBuild(ping, stun.BindingError, stun.ErrorCodeAttribute{Code: stun.CodeForbidden},
				stun.NewShortTermIntegrity(testRemotePwd), stun.Fingerprint)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				agent, err := NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled),
					WithBindingRequestHandler(func(*stun.Message, Candidate, Candidate, *CandidatePair) bool { return true }))
				require.NoError(t, err)
				defer func() { require.NoError(t, agent.GracefulClose()) }()

				failed := make(chan struct{})
				require.NoError(t, agent.OnConnectionStateChange(func(state ConnectionState) {
					if state == ConnectionStateFailed {
						close(failed)
					}
				}))
				localUfrag, localPwd, err := agent.GetLocalUserCredentials()
				require.NoError(t, err)

				local, remote := newHostLocal(t), newHostRemote(t)
				socket := &consentPacketConn{
					localCandidatePacketConn: localCandidatePacketConn{addr: local.addr()},
					incoming:                 make(chan []byte),
					closed:                   make(chan struct{}),
					remote:                   remote.addr(),
				}
				require.NoError(t, agent.AddVirtualCandidate(local, socket))
				_, err = agent.StartAccept(testRemoteUfrag, testRemotePwd)
				require.NoError(t, err)

				bindingRequest := func() *stun.Message {
					return stun.MustBuild(stun.BindingRequest, stun.TransactionID,
						AttrControlling(1), PriorityAttr(remote.Priority()),
						stun.NewUsername(localUfrag+":"+testRemoteUfrag),
						stun.NewShortTermIntegrity(localPwd), stun.Fingerprint)
				}
				socket.incoming <- bindingRequest().Raw
				synctest.Wait()
				require.NotNil(t, agent.getSelectedPair())

				// The fake clock stands still until the message is handled, so the
				// connectivity timer cannot revoke consent first.
				var message *stun.Message
				require.NoError(t, agent.loop.Run(agent.loop, func(context.Context) {
					message = tc.message(agent, bindingRequest)
				}))
				socket.incoming <- message.Raw
				synctest.Wait()

				select {
				case <-failed:
				default:
					require.FailNow(t, "handling the message did not finish failing the connection")
				}
				select {
				case <-local.context().(*candidateBase).closedCh: //nolint:forcetypeassert
				default:
					require.FailNow(t, "the candidate's receive loop is still running")
				}
				candidates, err := agent.GetLocalCandidates()
				require.NoError(t, err)
				require.Empty(t, candidates)
				require.Equal(t, int32(1), socket.closeCount.Load())
			})
		})
	}
}

type deadlineBlockingPacketConn struct {
	*blockingWritePacketConn
	writeDeadlineSet  chan struct{}
	writeDeadlineOnce sync.Once
}

func newDeadlineBlockingPacketConn() *deadlineBlockingPacketConn {
	return &deadlineBlockingPacketConn{
		blockingWritePacketConn: newBlockingWritePacketConn(),
		writeDeadlineSet:        make(chan struct{}),
	}
}

func (b *deadlineBlockingPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	b.writeStartedOnce.Do(func() {
		close(b.writeStarted)
	})

	select {
	case <-b.closed:
		return 0, io.ErrClosedPipe
	case <-b.writeDeadlineSet:
		return 0, os.ErrDeadlineExceeded
	}
}

func (b *deadlineBlockingPacketConn) SetDeadline(t time.Time) error {
	return b.SetWriteDeadline(t)
}

func (b *deadlineBlockingPacketConn) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() {
		b.writeDeadlineOnce.Do(func() {
			close(b.writeDeadlineSet)
		})
	}

	return nil
}

func TestUDPMuxSharedCandidateConsentAfterRenomination(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rule := AddressRewriteRule{Local: udpMuxTestIP1, External: []string{udpMuxTestIP2}, Mode: AddressRewriteAppend}
		agent, peer := gatherSharedUDPMuxAgents(t, rule, WithRenomination(DefaultNominationValueGenerator()))
		connectGathered(t, peer, agent)
		_, alias := renominateMuxAlias(t, agent)
		time.Sleep(2 * defaultKeepaliveInterval)
		synctest.Wait()
		selected := agent.getSelectedPair()
		require.NotNil(t, selected)
		require.Equal(t, alias.ID(), selected.Local.ID())
		require.Positive(t, selected.RequestsReceived())

		// Expiry of the reader's consent must not revoke the peer's selected pair.
		time.Sleep(consentFreshnessTimeout)
		synctest.Wait()
		require.Same(t, selected, agent.getSelectedPair())
		require.NotNil(t, peer.getSelectedPair())
	})
}

func TestUDPMuxWriteWatchdogIdleClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pc := newDeadlineBlockingPacketConn()
		mux, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: pc})
		require.NoError(t, err)
		defer func() { require.NoError(t, mux.Close()) }()
		idle, err := mux.GetConn("idle", pc.LocalAddr())
		require.NoError(t, err)
		writer, err := mux.GetConn("writer", pc.LocalAddr())
		require.NoError(t, err)

		result := make(chan error, 1)
		go func() {
			_, writeErr := writer.WriteTo([]byte("packet"), pc.LocalAddr())
			result <- writeErr
		}()
		<-pc.writeStarted

		// Candidate shutdown aborts writes before closing its mux connection.
		aborter, ok := idle.(writeAborter)
		require.True(t, ok)
		require.NoError(t, aborter.abortWrite())
		require.NoError(t, idle.Close())
		require.Equal(t, 5*time.Second, mux.writeAbortGrace)
		time.Sleep(5 * time.Second)
		synctest.Wait()

		select {
		case <-pc.writeDeadlineSet:
			require.FailNow(t, "closing idle A expired B's shared write deadline")
		default:
		}
		require.Empty(t, result, "B must remain pending after A's watchdog expires")
		require.NoError(t, mux.Close())
		require.ErrorIs(t, <-result, io.ErrClosedPipe)
	})
}

func TestAgentCloseAbortsBlockedUDPMuxWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		agent, err := NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled))
		require.NoError(t, err)

		udpConn := newDeadlineBlockingPacketConn()
		udpMux, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: udpConn})
		require.NoError(t, err)
		defer func() {
			_ = udpMux.Close()
		}()

		muxedConn, err := udpMux.GetConn(agent.localUfrag, udpConn.LocalAddr())
		require.NoError(t, err)

		local, err := NewCandidateHost(&CandidateHostConfig{Network: NetworkTypeUDP4.String(), Address: "192.0.2.1", Port: 1, Component: ComponentRTP})
		require.NoError(t, err)
		local.start(agent, muxedConn, agent.startedCh)

		remote, err := NewCandidateHost(&CandidateHostConfig{Network: NetworkTypeUDP4.String(), Address: "192.0.2.2", Port: 2, Component: ComponentRTP})
		require.NoError(t, err)

		msg, err := stun.Build(stun.BindingRequest, stun.TransactionID)
		require.NoError(t, err)

		runErr := make(chan error, 1)
		go func() {
			runErr <- agent.loop.Run(agent.loop, func(context.Context) {
				agent.sendSTUN(msg, local, remote)
			})
		}()

		select {
		case <-udpConn.writeStarted:
		case <-time.After(6 * time.Second):
			require.Fail(t, "timed out waiting for UDP mux write to block")
		}

		closeErr := make(chan error, 1)
		go func() {
			closeErr <- agent.Close()
		}()

		select {
		case err := <-closeErr:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			_ = udpConn.Close()
			<-closeErr
			require.Fail(t, "agent close did not abort blocked UDP mux write")
		}

		require.NoError(t, <-runErr)
	})
}

func TestAgentCloseAbortsBlockedUDPMuxSrflxGatherWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		udpConn := newDeadlineBlockingPacketConn()
		udpMux, err := NewUniversalUDPMuxDefault(UniversalUDPMuxParams{UDPConn: udpConn})
		require.NoError(t, err)
		defer func() {
			_ = udpMux.Close()
		}()
		agentGatherOptions := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeServerReflexive}), WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeSTUN, Host: "192.0.2.2", Port: 3478}})}
		agent, err := NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled), WithUDPMuxSrflx(udpMux))
		require.NoError(t, err)

		require.NoError(t, agent.OnCandidate(func(Candidate) {}))
		require.NoError(t, agent.Gather(agentGatherOptions...))

		select {
		case <-udpConn.writeStarted:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for UDP mux srflx gather write to block")
		}

		closeErr := make(chan error, 1)
		go func() {
			closeErr <- agent.Close()
		}()

		select {
		case err := <-closeErr:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			require.FailNow(t, "agent close did not abort blocked UDP mux srflx gather write")
		}
	})
}

func TestAgentCloseDoesNotAbortOtherAgentUDPMuxSrflxGatherWrite(t *testing.T) { //nolint:cyclop
	synctest.Test(t, func(t *testing.T) {
		udpConn := newDeadlineBlockingPacketConn()
		udpMux, err := NewUniversalUDPMuxDefault(UniversalUDPMuxParams{UDPConn: udpConn})
		require.NoError(t, err)
		defer func() {
			_ = udpMux.Close()
		}()

		agentGatherOptions := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeServerReflexive}), WithURLs([]*stun.URI{{Scheme: stun.SchemeTypeSTUN, Host: "192.0.2.2", Port: 3478}})}
		newSrflxAgent := func(t *testing.T) *Agent {
			t.Helper()
			agent, err := NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled), WithUDPMuxSrflx(udpMux))
			require.NoError(t, err)

			return agent
		}

		agent1 := newSrflxAgent(t)
		defer func() {
			_ = agent1.Close()
		}()

		agent2 := newSrflxAgent(t)
		defer func() {
			_ = agent2.Close()
		}()

		require.NoError(t, agent2.OnCandidate(func(Candidate) {}))
		require.NoError(t, agent2.Gather(agentGatherOptions...))

		select {
		case <-udpConn.writeStarted:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for second agent UDP mux srflx gather write to block")
		}

		closeErr := make(chan error, 1)
		go func() {
			closeErr <- agent1.Close()
		}()

		select {
		case err := <-closeErr:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			require.FailNow(t, "first agent close blocked")
		}

		select {
		case <-udpConn.writeDeadlineSet:
			require.FailNow(t, "first agent close aborted another agent's UDP mux srflx gather write")
		case <-time.After(5 * time.Second):
		}

		secondCloseErr := make(chan error, 1)
		go func() {
			secondCloseErr <- agent2.Close()
		}()

		select {
		case <-udpConn.writeDeadlineSet:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "second agent close did not abort its own UDP mux srflx gather write")
		}

		select {
		case err := <-secondCloseErr:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			require.FailNow(t, "second agent close blocked")
		}
	})
}

func TestAgentCloseClearsSharedUDPMuxAbortDeadlineForOtherAgent(t *testing.T) { //nolint:cyclop
	synctest.Test(t, func(t *testing.T) {
		udpConn := newBlockingDeadlinePacketConn()
		udpMux, err := NewUDPMuxDefault(UDPMuxParams{UDPConn: udpConn})
		require.NoError(t, err)
		defer func() {
			_ = udpMux.Close()
		}()

		newMuxAgent := func(t *testing.T) *Agent {
			t.Helper()
			agentGatherOptions := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeHost})}
			var agent *Agent
			agent, err = NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled), WithUDPMux(udpMux), WithIncludeLoopback())
			require.NoError(t, err)

			gatherAndCollectCandidates(t, agent, agentGatherOptions...)

			return agent
		}

		agent1 := newMuxAgent(t)
		defer func() {
			_ = agent1.Close()
		}()

		agent2 := newMuxAgent(t)
		defer func() {
			_ = agent2.Close()
		}()

		onlyLocalCandidate := func(t *testing.T, agent *Agent) Candidate {
			t.Helper()

			var candidates []Candidate
			candidates, err = agent.GetLocalCandidates()
			require.NoError(t, err)
			require.Len(t, candidates, 1)

			return candidates[0]
		}

		local1 := onlyLocalCandidate(t, agent1)
		local2 := onlyLocalCandidate(t, agent2)

		remote1, err := NewCandidateHost(&CandidateHostConfig{Network: NetworkTypeUDP4.String(), Address: "192.0.2.2", Port: 2, Component: ComponentRTP})
		require.NoError(t, err)

		remote2, err := NewCandidateHost(&CandidateHostConfig{Network: NetworkTypeUDP4.String(), Address: "192.0.2.3", Port: 3, Component: ComponentRTP})
		require.NoError(t, err)

		msg, err := stun.Build(stun.BindingRequest, stun.TransactionID)
		require.NoError(t, err)

		firstRunErr := make(chan error, 1)
		go func() {
			firstRunErr <- agent1.loop.Run(agent1.loop, func(context.Context) {
				agent1.sendSTUN(msg, local1, remote1)
			})
		}()

		select {
		case <-udpConn.firstWriteStarted:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for first agent write to block")
		}

		closeErr := make(chan error, 1)
		go func() {
			closeErr <- agent1.Close()
		}()

		select {
		case <-udpConn.deadlineSet:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for UDP mux abort deadline")
		}

		close(udpConn.allowFirstReturn)

		select {
		case <-udpConn.deadlineCleared:
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for UDP mux abort deadline to clear")
		}

		select {
		case err := <-closeErr:
			require.NoError(t, err)
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for first agent close")
		}

		require.NoError(t, <-firstRunErr)

		select {
		case <-udpConn.closed:
			require.FailNow(t, "shared UDP socket was closed by first agent")
		default:
		}

		const payload = "second"
		secondResult := make(chan struct {
			n   int
			err error
		}, 1)
		go func() {
			var n int
			var writeErr error
			runErr := agent2.loop.Run(agent2.loop, func(context.Context) {
				n, writeErr = local2.writeTo([]byte(payload), remote2)
			})
			if writeErr == nil {
				writeErr = runErr
			}
			secondResult <- struct {
				n   int
				err error
			}{n: n, err: writeErr}
		}()

		select {
		case result := <-secondResult:
			require.NoError(t, result.err)
			require.Equal(t, len(payload), result.n)
		case <-time.After(6 * time.Second):
			require.FailNow(t, "timed out waiting for second agent write")
		}
	})
}

// newNominationPeer attaches a peer to a virtual LAN with mDNS disabled.
func newNominationPeer(t *testing.T, router *vnet.Router, ips []string, opts ...AgentOption) *Agent {
	t.Helper()
	network, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: ips})
	require.NoError(t, err)
	require.NoError(t, router.AddNet(network))

	return newNominationAgent(t, network, opts...)
}

func newNominationAgent(t *testing.T, network transport.Net, opts ...AgentOption) *Agent {
	t.Helper()
	peer, err := NewAgent(append(opts, WithNet(network), WithMulticastDNSMode(MulticastDNSModeDisabled))...)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, peer.Close()) })

	return peer
}

// Start both peers after all trickled candidates have reached the checklists.
func startNominationChecks(t *testing.T, dialer, listener *Agent) {
	t.Helper()
	opts := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeHost})}
	gatherAndExchangeCandidates(t, dialer, listener, opts, opts)
	synctest.Wait()

	dialerUfrag, dialerPwd, err := dialer.GetLocalUserCredentials()
	require.NoError(t, err)
	listenerUfrag, listenerPwd, err := listener.GetLocalUserCredentials()
	require.NoError(t, err)
	_, err = listener.StartAccept(dialerUfrag, dialerPwd)
	require.NoError(t, err)
	_, err = dialer.StartDial(listenerUfrag, listenerPwd)
	require.NoError(t, err)
	synctest.Wait()
}

// A single host pair needs one ordinary check and one nomination, even without peer checks.
func TestHostNominationLatency(t *testing.T) {
	for _, tc := range []struct {
		name                string
		lite                bool
		rtt                 time.Duration
		dropFirstNomination bool
	}{
		{"lite nearby", true, 2 * time.Millisecond, false},
		{"lite", true, 30 * time.Millisecond, false},
		{"lite reply on check tick", true, defaultCheckInterval / 2, false},
		{"lite reply after check tick", true, 180 * time.Millisecond, false},
		{"lite lost nomination", true, 30 * time.Millisecond, true},
		{"full nearby", false, 2 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				router, err := vnet.NewRouter(&vnet.RouterConfig{
					CIDR: "192.0.2.0/24", MinDelay: tc.rtt / 2, LoggerFactory: logging.NewDefaultLoggerFactory(),
				})
				require.NoError(t, err)
				dialer := newNominationPeer(t, router, []string{udpMuxTestPeerIP})
				listener := newNominationPeer(t, router, []string{udpMuxTestIP1}, WithICELite(tc.lite))
				want := 2 * tc.rtt
				if tc.dropFirstNomination {
					want = defaultCheckInterval + tc.rtt
					dropped := false
					router.AddChunkFilter(func(chunk vnet.Chunk) bool {
						msg := &stun.Message{Raw: chunk.UserData()}
						if !dropped && msg.Decode() == nil && msg.Contains(stun.AttrUseCandidate) {
							dropped = true

							return false
						}

						return true
					})
				}
				require.NoError(t, router.Start())
				defer func() { require.NoError(t, router.Stop()) }()

				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				start := time.Now()
				startNominationChecks(t, dialer, listener)
				require.NoError(t, dialer.AwaitConnect(ctx))
				require.NoError(t, listener.AwaitConnect(ctx))
				require.Equal(t, want, time.Since(start))
				stats := listener.GetCandidatePairsStats()
				require.Len(t, stats, 1)
				require.Equal(t, uint64(2), stats[0].RequestsReceived)
				require.Equal(t, tc.lite, stats[0].RequestsSent == 0)
			})
		})
	}
}

type renominationPeers struct {
	router           *vnet.Router
	dialer, listener *Agent
	local, low, high Candidate
}

// Start a two-route ICE-lite connection with a 30 ms RTT.
func startRenominationPeers(t *testing.T, opts ...AgentOption) renominationPeers {
	t.Helper()
	router, err := vnet.NewRouter(&vnet.RouterConfig{
		CIDR: "192.0.2.0/24", MinDelay: 15 * time.Millisecond, LoggerFactory: logging.NewDefaultLoggerFactory(),
	})
	require.NoError(t, err)
	opts = append(opts, WithRenomination(DefaultNominationValueGenerator()))
	dialer := newNominationPeer(t, router, []string{udpMuxTestPeerIP}, opts...)
	listener := newNominationPeer(t, router, []string{udpMuxTestIP1, udpMuxTestIP2}, WithICELite(true))

	return startRouteChecks(t, router, dialer, listener)
}

func startRouteChecks(t *testing.T, router *vnet.Router, dialer, listener *Agent) renominationPeers {
	t.Helper()
	require.NoError(t, router.Start())
	t.Cleanup(func() { require.NoError(t, router.Stop()) })
	startNominationChecks(t, dialer, listener)

	locals, err := dialer.GetLocalCandidates()
	require.NoError(t, err)
	require.Len(t, locals, 1)
	remotes, err := dialer.GetRemoteCandidates()
	require.NoError(t, err)
	require.Len(t, remotes, 2)
	low, high := remotes[0], remotes[1]
	if low.Priority() > high.Priority() {
		low, high = high, low
	}
	require.Less(t, low.Priority(), high.Priority())

	return renominationPeers{
		router: router, dialer: dialer, listener: listener,
		local: locals[0], low: low, high: high,
	}
}

// Check both ends because conflicting nominations can leave the peers on different routes.
func (p renominationPeers) requireSelectedRoute(t *testing.T, remote Candidate) {
	t.Helper()
	outgoing, err := p.dialer.GetSelectedCandidatePair()
	require.NoError(t, err)
	incoming, err := p.listener.GetSelectedCandidatePair()
	require.NoError(t, err)
	require.NotNil(t, outgoing)
	require.NotNil(t, incoming)
	require.Equal(t, remote.Address(), outgoing.Remote.Address())
	require.Equal(t, remote.Address(), incoming.Local.Address())
}

// An ordinary success or retry must not override an explicit nomination.
func TestNominationDuringExplicitRenomination(t *testing.T) {
	for _, at := range []time.Duration{10 * time.Millisecond, 40 * time.Millisecond, 70 * time.Millisecond, 195 * time.Millisecond} {
		t.Run(at.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				peers := startRenominationPeers(t)
				ordinary := 0
				peers.router.AddChunkFilter(func(chunk vnet.Chunk) bool {
					msg := &stun.Message{Raw: chunk.UserData()}
					if msg.Decode() != nil || !msg.Contains(stun.AttrUseCandidate) || msg.Contains(DefaultNominationAttribute) {
						return true
					}
					ordinary++

					return ordinary > 1
				})

				<-time.After(at)
				require.NoError(t, peers.dialer.RenominateCandidate(peers.local, peers.low))
				<-time.After(35 * time.Second)
				synctest.Wait()
				peers.requireSelectedRoute(t, peers.low)
				if at < 30*time.Millisecond {
					require.Zero(t, ordinary)
				} else {
					require.Equal(t, 1, ordinary, "the dropped ordinary nomination must not be retried")
				}
			})
		})
	}
}

// A lost explicit request must not hold up ordinary selection until STUN expiry.
func TestExplicitNominationFallback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		silent bool
	}{
		{"lost request", false},
		{"silent route", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				peers := startRenominationPeers(t, WithDisconnectedTimeout(time.Second), WithFailedTimeout(time.Second))
				target := peers.high
				if tc.silent {
					target = peers.low
					silent := &net.UDPAddr{IP: net.ParseIP(target.Address()), Port: target.Port()}
					peers.router.AddChunkFilter(func(chunk vnet.Chunk) bool {
						return chunk.DestinationAddr().String() != silent.String()
					})
				} else {
					peers.router.AddChunkFilter(func(chunk vnet.Chunk) bool {
						msg := &stun.Message{Raw: chunk.UserData()}

						return msg.Decode() != nil || !msg.Contains(DefaultNominationAttribute)
					})
				}

				<-time.After(10 * time.Millisecond)
				start := time.Now()
				require.NoError(t, peers.dialer.RenominateCandidate(peers.local, target))
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				require.NoError(t, peers.dialer.AwaitConnect(ctx))
				require.Equal(t, defaultCheckInterval+30*time.Millisecond, time.Since(start))
				peers.requireSelectedRoute(t, peers.high)
			})
		})
	}
}

// Dropping both the explicit request and the first fallback must leave ordinary retries enabled.
func TestExplicitNominationFallbackRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peers := startRenominationPeers(t)
		var numbered []bool
		peers.router.AddChunkFilter(func(chunk vnet.Chunk) bool {
			msg := &stun.Message{Raw: chunk.UserData()}
			if msg.Decode() != nil || !msg.Contains(stun.AttrUseCandidate) {
				return true
			}
			numbered = append(numbered, msg.Contains(DefaultNominationAttribute))

			return len(numbered) > 2
		})

		<-time.After(10 * time.Millisecond)
		start := time.Now()
		require.NoError(t, peers.dialer.RenominateCandidate(peers.local, peers.low))
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		require.NoError(t, peers.dialer.AwaitConnect(ctx))
		synctest.Wait()
		require.Equal(t, 2*defaultCheckInterval+30*time.Millisecond, time.Since(start))
		require.Equal(t, []bool{true, false, false}, numbered)
		peers.requireSelectedRoute(t, peers.high)
	})
}

// Delay only the preferred route so slow packets cannot hold up the other route.
type nominationRouteNet struct {
	transport.Net
	delay time.Duration
}

func (n nominationRouteNet) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	conn, err := n.Net.ListenUDP(network, addr)
	if err != nil {
		return nil, err
	}

	return &nominationRouteConn{UDPConn: conn, delay: n.delay}, nil
}

type nominationRouteConn struct {
	transport.UDPConn
	delay time.Duration
}

func (c *nominationRouteConn) WriteTo(packet []byte, dst net.Addr) (int, error) {
	slow := func(addr net.Addr) bool {
		udpAddr, ok := addr.(*net.UDPAddr)

		return ok && udpAddr.IP.String() == udpMuxTestIP1
	}
	if !slow(c.LocalAddr()) && !slow(dst) {
		return c.UDPConn.WriteTo(packet, dst)
	}

	data := bytes.Clone(packet)
	time.AfterFunc(c.delay, func() { _, _ = c.UDPConn.WriteTo(data, dst) })

	return len(packet), nil
}

// A full peer may defer the explicit nomination until its own slow check succeeds.
func TestFullICEExplicitNomination(t *testing.T) {
	for _, rtt := range []time.Duration{240 * time.Millisecond, 300 * time.Millisecond} {
		t.Run(rtt.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const fastRTT = 20 * time.Millisecond
				router, err := vnet.NewRouter(&vnet.RouterConfig{
					CIDR: "192.0.2.0/24", MinDelay: fastRTT / 2, LoggerFactory: logging.NewDefaultLoggerFactory(),
				})
				require.NoError(t, err)
				newPeer := func(ips []string, opts ...AgentOption) *Agent {
					network, netErr := vnet.NewNet(&vnet.NetConfig{StaticIPs: ips})
					require.NoError(t, netErr)
					require.NoError(t, router.AddNet(network))

					return newNominationAgent(t, nominationRouteNet{Net: network, delay: (rtt - fastRTT) / 2}, opts...)
				}
				dialer := newPeer([]string{udpMuxTestPeerIP}, WithRenomination(DefaultNominationValueGenerator()))
				listener := newPeer([]string{udpMuxTestIP1, udpMuxTestIP2})
				peers := startRouteChecks(t, router, dialer, listener)
				for _, peer := range []*Agent{dialer, listener} {
					require.NoError(t, peer.OnConnectionStateChange(func(state ConnectionState) {
						assert.NotEqual(t, ConnectionStateDisconnected, state)
						assert.NotEqual(t, ConnectionStateFailed, state)
					}))
				}
				require.Equal(t, udpMuxTestIP1, peers.high.Address())

				<-time.After(10 * time.Millisecond)
				require.NoError(t, dialer.RenominateCandidate(peers.local, peers.high))
				<-time.After(time.Second)
				synctest.Wait()
				peers.requireSelectedRoute(t, peers.high)
				<-time.After(35 * time.Second)
				synctest.Wait()
				peers.requireSelectedRoute(t, peers.high)
			})
		})
	}
}

// newNominationRoutes starts a dialer with two answer-only endpoints, lower priority first.
func newNominationRoutes(t *testing.T) (*Agent, net.PacketConn, net.PacketConn) {
	t.Helper()
	peers, network, stop := newUDPMuxTestVNet(t, udpMuxTestIP1, udpMuxTestIP2)
	t.Cleanup(stop)
	dialer, err := NewAgent(WithNet(network), WithMulticastDNSMode(MulticastDNSModeDisabled))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, dialer.Close()) })
	gatherAndCollectCandidates(t, dialer, WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeHost}))

	addRoute := func(ip string, priority uint32) net.PacketConn {
		addr := &net.UDPAddr{IP: net.ParseIP(ip), Port: 1234}
		remote := mustCandidateHost(t, &CandidateHostConfig{
			Network: udp4, Address: ip, Port: addr.Port, Component: ComponentRTP, Priority: priority,
		})
		conn, err := peers.ListenPacket(udp4, addr.String())
		require.NoError(t, err)
		require.NoError(t, dialer.AddRemoteCandidate(remote))

		return conn
	}
	low := addRoute(udpMuxTestIP1, 100)
	high := addRoute(udpMuxTestIP2, 200)
	t.Cleanup(func() { require.NoError(t, high.Close()) })
	synctest.Wait()
	_, dialErr := dialer.StartDial(testRemoteUfrag, testRemotePwd)
	require.NoError(t, dialErr)

	return dialer, low, high
}

// readRouteCheck returns a reply that the test delivers at the desired virtual time.
func readRouteCheck(t *testing.T, conn net.PacketConn, nomination bool) func() {
	t.Helper()
	buf := make([]byte, receiveMTU)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Millisecond)))
	n, addr, err := conn.ReadFrom(buf)
	require.NoError(t, err)
	req := &stun.Message{Raw: buf[:n]}
	require.NoError(t, req.Decode())
	require.Equal(t, nomination, req.Contains(stun.AttrUseCandidate))

	return func() {
		t.Helper()
		resp := stun.MustBuild(req, stun.BindingSuccess, stun.NewShortTermIntegrity(testRemotePwd), stun.Fingerprint)
		_, writeErr := conn.WriteTo(resp.Raw, addr)
		require.NoError(t, writeErr)
		synctest.Wait()
	}
}

// A fast but short-lived route must not preempt a higher-priority check in flight.
func TestNominationWaitsForBetterRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dialer, low, high := newNominationRoutes(t)
		start := time.Now()
		answerLow := readRouteCheck(t, low, false)
		answerHigh := readRouteCheck(t, high, false)
		<-time.After(30 * time.Millisecond)
		answerLow()
		<-time.After(5 * time.Millisecond)
		require.NoError(t, low.Close())
		stats := dialer.GetCandidatePairsStats()
		require.Len(t, stats, 2)
		for _, pair := range stats {
			require.Equal(t, uint64(1), pair.RequestsSent, "neither route should be nominated yet")
		}

		<-time.After(65 * time.Millisecond)
		answerHigh()
		ack := readRouteCheck(t, high, true)
		<-time.After(100 * time.Millisecond)
		synctest.Wait() // Process the check tick before delivering the reply.
		ack()
		require.Equal(t, 200*time.Millisecond, time.Since(start))
		stats = dialer.GetCandidatePairsStats()
		require.Len(t, stats, 2)
		require.Equal(t, uint64(3), stats[0].RequestsSent+stats[1].RequestsSent)
		selected, err := dialer.GetSelectedCandidatePair()
		require.NoError(t, err)
		require.NotNil(t, selected)
		require.Equal(t, udpMuxTestIP2, selected.Remote.Address())
	})
}

// A failed pair can still answer its last check while a lower-priority route recovers.
func TestNominationAfterCheckLimit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		highReplies bool
	}{
		{"better route replies late", true},
		{"better route stays silent", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dialer, low, high := newNominationRoutes(t)
				start := time.Now()
				<-time.After((defaultMaxBindingRequests + 1) * defaultCheckInterval)
				synctest.Wait()
				stats := dialer.GetCandidatePairsStats()
				require.Len(t, stats, 2)
				for _, pair := range stats {
					require.Equal(t, CandidatePairStateFailed, pair.State)
					require.Equal(t, uint64(defaultMaxBindingRequests+1), pair.RequestsSent)
				}
				for range defaultMaxBindingRequests {
					readRouteCheck(t, low, false)
					readRouteCheck(t, high, false)
				}
				answerLow := readRouteCheck(t, low, false)
				answerHigh := readRouteCheck(t, high, false)
				<-time.After(30 * time.Millisecond)
				answerLow()
				<-time.After(5 * time.Millisecond)
				for _, pair := range dialer.GetCandidatePairsStats() {
					require.Equal(t, uint64(defaultMaxBindingRequests+1), pair.RequestsSent, "premature nomination")
				}
				route, want := low, udpMuxTestIP1
				if tc.highReplies {
					require.NoError(t, low.Close())
					route, want = high, udpMuxTestIP2
				} else {
					defer func() { require.NoError(t, low.Close()) }()
				}

				<-time.After(65 * time.Millisecond)
				if tc.highReplies {
					answerHigh()
				}
				<-time.After(100 * time.Millisecond)
				synctest.Wait()
				ack := readRouteCheck(t, route, true)
				ack()
				require.Equal(t, (defaultMaxBindingRequests+2)*defaultCheckInterval, time.Since(start))
				selected, err := dialer.GetSelectedCandidatePair()
				require.NoError(t, err)
				require.NotNil(t, selected)
				require.Equal(t, want, selected.Remote.Address())
			})
		})
	}
}

// An early success stays eligible for the periodic fallback once both waits expire.
func TestNominationAcceptanceWait(t *testing.T) {
	host := newHostLocal(t)
	host.conn = &mockPacketConnWithCapture{}
	relay := newRelayRemote(t)
	relay.conn = &mockPacketConnWithCapture{}
	for _, tc := range []struct {
		name          string
		local, remote Candidate
		wait          time.Duration
	}{
		{"remote srflx", host, newSrflxRemote(t), defaultSrflxAcceptanceMinWait},
		{"remote prflx", host, newPrflxRemote(t), defaultPrflxAcceptanceMinWait},
		{"local relay", relay, newHostRemote(t), defaultRelayAcceptanceMinWait},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				agent, err := NewAgent(WithMulticastDNSMode(MulticastDNSModeDisabled))
				require.NoError(t, err)
				defer func() { require.NoError(t, agent.Close()) }()
				agent.setRole(true)
				selector := agent.getSelector()
				pair := agent.addPair(tc.local, tc.remote)
				selector.ContactCandidates()
				require.Len(t, agent.pendingBindingRequests, 1)
				req := agent.pendingBindingRequests[0]
				resp := stun.MustBuild(stun.BindingSuccess, stun.NewTransactionIDSetter(req.transactionID))

				<-time.After(tc.wait - time.Nanosecond)
				selector.HandleSuccessResponse(resp, pair.Local, pair.Remote, req.destination)
				require.Equal(t, CandidatePairStateSucceeded, pair.state)
				require.Empty(t, agent.pendingBindingRequests)

				<-time.After(time.Nanosecond)
				selector.ContactCandidates()
				require.Len(t, agent.pendingBindingRequests, 1)
				require.True(t, agent.pendingBindingRequests[0].isUseCandidate)
			})
		})
	}
}
