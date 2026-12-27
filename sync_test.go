// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25 && !js

package ice

import (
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
	"github.com/pion/transport/v5/vnet"
	"github.com/stretchr/testify/require"
)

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
				newPeer := func(ip string, lite bool) *Agent {
					network, netErr := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{ip}})
					require.NoError(t, netErr)
					require.NoError(t, router.AddNet(network))
					peer, agentErr := NewAgent(WithNet(network), WithMulticastDNSMode(MulticastDNSModeDisabled), WithICELite(lite))
					require.NoError(t, agentErr)
					t.Cleanup(func() { require.NoError(t, peer.Close()) })

					return peer
				}
				dialer := newPeer("192.0.2.1", false)
				listener := newPeer("192.0.2.2", tc.lite)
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

				opts := []GatherOption{WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeHost})}
				gatherAndExchangeCandidates(t, dialer, listener, opts, opts)
				synctest.Wait() // Finish adding candidates before either side starts checking.

				dialerUfrag, dialerPwd, err := dialer.GetLocalUserCredentials()
				require.NoError(t, err)
				listenerUfrag, listenerPwd, err := listener.GetLocalUserCredentials()
				require.NoError(t, err)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				start := time.Now()
				_, err = listener.StartAccept(dialerUfrag, dialerPwd)
				require.NoError(t, err)
				_, err = dialer.Dial(ctx, listenerUfrag, listenerPwd)
				require.NoError(t, err)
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

// A fast but short-lived route must not preempt a higher-priority check in flight.
func TestNominationWaitsForBetterRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peers, network, stop := newUDPMuxTestVNet(t, udpMuxTestIP1, udpMuxTestIP2)
		defer stop()
		dialer, err := NewAgent(WithNet(network), WithMulticastDNSMode(MulticastDNSModeDisabled))
		require.NoError(t, err)
		defer func() { require.NoError(t, dialer.Close()) }()
		gatherAndCollectCandidates(t, dialer, WithNetworkTypes([]NetworkType{NetworkTypeUDP4}), WithCandidateTypes([]CandidateType{CandidateTypeHost}))

		addRoute := func(ip string, priority uint32) net.PacketConn {
			remote := mustCandidateHost(t, &CandidateHostConfig{
				Network: udp4, Address: ip, Port: 1234, Component: ComponentRTP, Priority: priority,
			})
			conn, err := peers.ListenPacket(udp4, remote.addr().String())
			require.NoError(t, err)
			require.NoError(t, dialer.AddRemoteCandidate(remote))

			return conn
		}
		low := addRoute(udpMuxTestIP1, 100)
		high := addRoute(udpMuxTestIP2, 200)
		defer func() { require.NoError(t, high.Close()) }()
		synctest.Wait()
		_, dialErr := dialer.StartDial(testRemoteUfrag, testRemotePwd)
		require.NoError(t, dialErr)

		answer := func(conn net.PacketConn, nomination bool) {
			t.Helper()
			buf := make([]byte, receiveMTU)
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Millisecond)))
			n, addr, err := conn.ReadFrom(buf)
			require.NoError(t, err)
			req := &stun.Message{Raw: buf[:n]}
			require.NoError(t, req.Decode())
			require.Equal(t, nomination, req.Contains(stun.AttrUseCandidate))
			if nomination {
				<-time.After(100 * time.Millisecond)
				synctest.Wait() // Process the check tick before delivering the reply.
			}
			resp := stun.MustBuild(req, stun.BindingSuccess, stun.NewShortTermIntegrity(testRemotePwd), stun.Fingerprint)
			_, err = conn.WriteTo(resp.Raw, addr)
			require.NoError(t, err)
			synctest.Wait()
		}

		start := time.Now()
		<-time.After(30 * time.Millisecond)
		answer(low, false)
		<-time.After(5 * time.Millisecond)
		require.NoError(t, low.Close())
		stats := dialer.GetCandidatePairsStats()
		require.Len(t, stats, 2)
		for _, pair := range stats {
			require.Equal(t, uint64(1), pair.RequestsSent, "neither route should be nominated yet")
		}

		<-time.After(65 * time.Millisecond)
		answer(high, false)
		answer(high, true)
		require.Equal(t, 200*time.Millisecond, time.Since(start))
		stats = dialer.GetCandidatePairsStats()
		require.Len(t, stats, 2)
		require.Equal(t, uint64(3), stats[0].RequestsSent+stats[1].RequestsSent)
		selected, pairErr := dialer.GetSelectedCandidatePair()
		require.NoError(t, pairErr)
		require.NotNil(t, selected)
		require.Equal(t, udpMuxTestIP2, selected.Remote.Address())
	})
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
