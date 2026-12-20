package client

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

type mockReconnectClient struct {
	tcpFn      func(addr string) (net.Conn, error)
	closeCount atomic.Int32
}

func (m *mockReconnectClient) TCP(addr string) (net.Conn, error) {
	if m.tcpFn != nil {
		return m.tcpFn(addr)
	}
	return nil, nil
}

func (m *mockReconnectClient) UDP() (HyUDPConn, error) {
	return nil, nil
}

func (m *mockReconnectClient) Close() error {
	m.closeCount.Add(1)
	return nil
}

func TestReconnectableClientClosesOldClientOnClosedError(t *testing.T) {
	mock1 := &mockReconnectClient{
		tcpFn: func(string) (net.Conn, error) {
			return nil, coreErrs.ClosedError{}
		},
	}

	var configCalls atomic.Int32
	sentinel := errors.New("reconnect attempted")
	rc := &reconnectableClientImpl{
		client: mock1,
		configFunc: func() (*Config, error) {
			configCalls.Add(1)
			// At reconnect time, old client must already have been closed exactly once.
			assert.Equal(t, int32(1), mock1.closeCount.Load())
			return nil, sentinel
		},
	}

	_, err := rc.TCP("example.com:80")
	require.ErrorIs(t, err, coreErrs.ClosedError{})
	assert.Equal(t, int32(1), mock1.closeCount.Load())
	assert.Nil(t, rc.client)

	// Next call must trigger reconnect().
	_, err = rc.TCP("example.com:80")
	require.ErrorIs(t, err, sentinel)
	assert.Equal(t, int32(1), configCalls.Load())
	assert.Equal(t, int32(1), mock1.closeCount.Load())
}

func TestReconnectableClientConcurrentClosedErrorClosesOnce(t *testing.T) {
	const workers = 16
	ready := make(chan struct{})
	var entered sync.WaitGroup
	entered.Add(workers)

	mock1 := &mockReconnectClient{
		tcpFn: func(string) (net.Conn, error) {
			entered.Done()
			<-ready
			return nil, coreErrs.ClosedError{}
		},
	}

	rc := &reconnectableClientImpl{
		client: mock1,
		configFunc: func() (*Config, error) {
			return nil, errors.New("stop")
		},
	}

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			_, _ = rc.TCP("example.com:80")
		}()
	}

	entered.Wait()
	close(ready)
	wg.Wait()

	assert.Equal(t, int32(1), mock1.closeCount.Load())
	assert.Nil(t, rc.client)
	require.NoError(t, rc.Close())
	assert.Equal(t, int32(1), mock1.closeCount.Load())
}
