package session

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Lifailon/ssh-bot/pkg/inventory"
)

type testResolver struct {
	targets map[string]inventory.DeviceTarget
}

func (r *testResolver) ResolveBySiteID(siteID string) (inventory.DeviceTarget, error) {
	target, ok := r.targets[siteID]
	if !ok {
		return inventory.DeviceTarget{}, fmt.Errorf("site not found")
	}
	return target, nil
}

type testClient struct {
	once   sync.Once
	closed chan struct{}
}

func newTestClient() *testClient {
	return &testClient{closed: make(chan struct{})}
}

func (c *testClient) Close() error {
	c.once.Do(func() {
		close(c.closed)
	})
	return nil
}

func testTarget(siteID string) inventory.DeviceTarget {
	enabled := true
	return inventory.DeviceTarget{
		Device: inventory.Device{
			SiteID:       siteID,
			DeviceName:   "DEVICE-" + siteID,
			ManagementIP: "192.0.2.10",
			GatewayID:    "GW01",
			Enabled:      &enabled,
		},
		Gateway: inventory.Gateway{
			GatewayID:   "GW01",
			Address:     "192.0.2.1",
			SSHPort:     22,
			SSHUsername: "test",
			Enabled:     &enabled,
		},
	}
}

func testResolverFor(siteIDs ...string) *testResolver {
	targets := make(map[string]inventory.DeviceTarget)
	for _, id := range siteIDs {
		targets[id] = testTarget(id)
	}
	return &testResolver{targets: targets}
}

func newTestManager(
	t *testing.T,
	resolver Resolver,
	connector Connector,
	maxGlobal int,
	maxAdmin int,
	idleTimeout time.Duration,
	reapInterval time.Duration,
) *Manager {
	t.Helper()

	m, err := NewManager(resolver, connector, ManagerConfig{
		MaxActiveSessions:   maxGlobal,
		MaxSessionsPerAdmin: maxAdmin,
		IdleTimeout:         idleTimeout,
		ReapInterval:        reapInterval,
	})
	if err != nil {
		t.Fatalf("NewManager() error: %v", err)
	}
	return m
}

func immediateConnector() (Connector, *testClient) {
	client := newTestClient()
	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		return client, nil
	})
	return connector, client
}

func TestSessionLimits(t *testing.T) {
	resolver := testResolverFor("SITE1", "SITE2", "SITE3")
	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		return newTestClient(), nil
	})
	m := newTestManager(t, resolver, connector, 2, 1, time.Minute, time.Second)
	defer m.Close()

	if _, err := m.Open(context.Background(), 100, "SITE1"); err != nil {
		t.Fatalf("first Open() error: %v", err)
	}

	if _, err := m.Open(context.Background(), 100, "SITE2"); !errors.Is(err, ErrSessionLimitAdmin) {
		t.Fatalf("expected ErrSessionLimitAdmin, got: %v", err)
	}

	if _, err := m.Open(context.Background(), 200, "SITE2"); err != nil {
		t.Fatalf("second administrator Open() error: %v", err)
	}

	if _, err := m.Open(context.Background(), 300, "SITE3"); !errors.Is(err, ErrSessionLimitGlobal) {
		t.Fatalf("expected ErrSessionLimitGlobal, got: %v", err)
	}
}

func TestDuplicateDeviceWhileConnecting(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	client := newTestClient()

	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		close(entered)
		<-release
		return client, nil
	})

	m := newTestManager(t, testResolverFor("SITE1"), connector, 5, 3, time.Minute, time.Second)
	defer m.Close()

	result := make(chan error, 1)
	go func() {
		_, err := m.Open(context.Background(), 100, "SITE1")
		result <- err
	}()

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("connector was not entered")
	}

	if _, err := m.Open(context.Background(), 200, "SITE1"); !errors.Is(err, ErrDeviceSessionExists) {
		t.Fatalf("expected ErrDeviceSessionExists, got: %v", err)
	}

	close(release)

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("first Open() error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("first Open() did not finish")
	}
}

func TestConnectionFailureReleasesReservation(t *testing.T) {
	sentinelErr := errors.New("simulated connection failure")
	var calls int
	var mu sync.Mutex
	client := newTestClient()

	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			return nil, sentinelErr
		}
		return client, nil
	})

	m := newTestManager(t, testResolverFor("SITE1"), connector, 2, 2, time.Minute, time.Second)
	defer m.Close()

	if _, err := m.Open(context.Background(), 100, "SITE1"); !errors.Is(err, sentinelErr) {
		t.Fatal("expected connection failure")
	}

	info, err := m.Open(context.Background(), 100, "SITE1")
	if err != nil {
		t.Fatalf("retry Open() failed: %v", err)
	}
	if info.State != StateActive {
		t.Fatalf("expected ACTIVE, got %s", info.State)
	}
}

func TestCallerCancellationDoesNotActivateSession(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	client := newTestClient()
	var enteredOnce sync.Once

	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		firstCall := false
		enteredOnce.Do(func() {
			firstCall = true
			close(entered)
		})

		if firstCall {
			<-release
		}

		// Simulate a connector that returns success despite cancellation.
		return client, nil
	})

	m := newTestManager(t, testResolverFor("SITE1"), connector, 2, 2, time.Minute, time.Second)
	defer m.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	result := make(chan error, 1)
	go func() {
		_, err := m.Open(ctx, 100, "SITE1")
		result <- err
	}()

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("connector was not entered")
	}

	cancel()
	close(release)

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("expected cancellation error")
		}
	case <-time.After(time.Second):
		t.Fatal("Open() did not finish after cancellation")
	}

	select {
	case <-client.closed:
	case <-time.After(time.Second):
		t.Fatal("client was not closed after caller cancellation")
	}

	if _, err := m.Open(context.Background(), 100, "SITE1"); err != nil {
		t.Fatalf("reservation was not released after cancellation: %v", err)
	}
}

func TestManagerShutdownDuringConnection(t *testing.T) {
	entered := make(chan struct{})

	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	})

	m := newTestManager(t, testResolverFor("SITE1"), connector, 2, 2, time.Minute, time.Second)

	openResult := make(chan error, 1)
	go func() {
		_, err := m.Open(context.Background(), 100, "SITE1")
		openResult <- err
	}()

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("connector was not entered")
	}

	closeResult := make(chan error, 1)
	go func() {
		closeResult <- m.Close()
	}()

	select {
	case err := <-openResult:
		if err == nil {
			t.Fatal("expected Open() to fail during shutdown")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Open() did not finish during shutdown")
	}

	select {
	case err := <-closeResult:
		if err != nil {
			t.Fatalf("Close() error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close() did not finish")
	}

	if _, err := m.Open(context.Background(), 100, "SITE1"); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("expected ErrManagerClosed, got: %v", err)
	}
}

func TestSessionOwnershipAndIsolation(t *testing.T) {
	resolver := testResolverFor("SITE1", "SITE2")
	connector, _ := immediateConnector()
	m := newTestManager(t, resolver, connector, 5, 3, time.Minute, time.Second)
	defer m.Close()

	info, err := m.Open(context.Background(), 100, "SITE1")
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}

	if _, err := m.Get(info.ID, 200); !errors.Is(err, ErrSessionForbidden) {
		t.Fatalf("expected ErrSessionForbidden, got: %v", err)
	}

	if err := m.Touch(info.ID, 200); !errors.Is(err, ErrSessionForbidden) {
		t.Fatalf("expected ErrSessionForbidden from Touch(), got: %v", err)
	}

	if err := m.CloseSession(info.ID, 200); !errors.Is(err, ErrSessionForbidden) {
		t.Fatalf("expected ErrSessionForbidden from CloseSession(), got: %v", err)
	}

	list, err := m.List(200)
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("administrator 200 should see no sessions, got %d", len(list))
	}

	list, err = m.List(100)
	if err != nil {
		t.Fatalf("owner List() error: %v", err)
	}
	if len(list) != 1 || list[0].ID != info.ID {
		t.Fatalf("owner should see exactly their session")
	}
}

func TestIdleReaperClosesSession(t *testing.T) {
	resolver := testResolverFor("SITE1")
	connector, client := immediateConnector()
	m := newTestManager(t, resolver, connector, 2, 2, 40*time.Millisecond, 5*time.Millisecond)
	defer m.Close()

	info, err := m.Open(context.Background(), 100, "SITE1")
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}

	select {
	case <-client.closed:
	case <-time.After(time.Second):
		t.Fatal("idle reaper did not close the SSH client")
	}

	if _, err := m.Get(info.ID, 100); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after idle expiration, got: %v", err)
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	connector, client := immediateConnector()
	m := newTestManager(t, testResolverFor("SITE1"), connector, 2, 2, time.Minute, time.Second)

	if _, err := m.Open(context.Background(), 100, "SITE1"); err != nil {
		t.Fatalf("Open() error: %v", err)
	}

	if err := m.Close(); err != nil {
		t.Fatalf("first Close() error: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("second Close() error: %v", err)
	}

	select {
	case <-client.closed:
	default:
		t.Fatal("SSH client was not closed")
	}
}

func TestResolverFailureReleasesReservation(t *testing.T) {
	resolver := &testResolver{
		targets: make(map[string]inventory.DeviceTarget),
	}

	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		return newTestClient(), nil
	})

	m := newTestManager(
		t,
		resolver,
		connector,
		2,
		2,
		time.Minute,
		time.Second,
	)
	defer m.Close()

	// Resolver belum memiliki SITE1.
	if _, err := m.Open(context.Background(), 100, "SITE1"); err == nil {
		t.Fatal("expected resolver failure")
	}

	// Tambahkan SITE1 setelah kegagalan pertama.
	resolver.targets["SITE1"] = testTarget("SITE1")

	info, err := m.Open(context.Background(), 100, "SITE1")
	if err != nil {
		t.Fatalf("Open() failed after resolver recovery: %v", err)
	}

	if info.State != StateActive {
		t.Fatalf("expected ACTIVE, got %s", info.State)
	}
}

func TestNilClientWithoutErrorRejected(t *testing.T) {
	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		return nil, nil
	})

	m := newTestManager(
		t,
		testResolverFor("SITE1"),
		connector,
		2,
		2,
		time.Minute,
		time.Second,
	)
	defer m.Close()

	if _, err := m.Open(context.Background(), 100, "SITE1"); err == nil {
		t.Fatal("expected error when connector returns nil client without error")
	}

	// Pastikan reservasi tidak tertinggal.
	info, err := m.Open(context.Background(), 100, "SITE1")
	if err == nil {
		t.Fatalf("expected retry to fail with nil client, got ACTIVE session: %+v", info)
	}

	list, err := m.List(100)
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}

	if len(list) != 0 {
		t.Fatalf("expected no active sessions, got %d", len(list))
	}
}

func TestLateConnectionAfterManagerShutdown(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	client := newTestClient()

	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		close(entered)

		// Sengaja mengabaikan ctx.Done().
		<-release
		return client, nil
	})

	m := newTestManager(
		t,
		testResolverFor("SITE1"),
		connector,
		2,
		2,
		time.Minute,
		time.Second,
	)

	openResult := make(chan error, 1)
	go func() {
		_, err := m.Open(context.Background(), 100, "SITE1")
		openResult <- err
	}()

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("connector was not entered")
	}

	closeResult := make(chan error, 1)
	go func() {
		closeResult <- m.Close()
	}()

	// Pastikan shutdown sudah memblokir pembukaan sesi baru.
	deadline := time.After(time.Second)
	for {
		_, err := m.Open(context.Background(), 200, "SITE1")
		if errors.Is(err, ErrManagerClosed) {
			break
		}
		select {
		case <-deadline:
			t.Fatal("manager did not enter closed state")
		case <-time.After(5 * time.Millisecond):
		}
	}

	// Lepaskan connector setelah manager ditutup.
	close(release)

	select {
	case err := <-openResult:
		if !errors.Is(err, ErrManagerClosed) {
			t.Fatalf("expected ErrManagerClosed, got: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Open() did not finish after late connection")
	}

	select {
	case <-client.closed:
	case <-time.After(time.Second):
		t.Fatal("late SSH client was not closed")
	}

	select {
	case err := <-closeResult:
		if err != nil {
			t.Fatalf("Close() error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close() did not finish")
	}
}

func TestConcurrentSessionLimits(t *testing.T) {
	const (
		totalRequests = 10
		maxGlobal     = 5
		maxPerAdmin   = 3
	)

	siteIDs := make([]string, totalRequests)
	for i := range siteIDs {
		siteIDs[i] = fmt.Sprintf("SITE%02d", i+1)
	}

	entered := make(chan struct{}, totalRequests)
	release := make(chan struct{})

	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		entered <- struct{}{}
		<-release
		return newTestClient(), nil
	})

	m := newTestManager(
		t,
		testResolverFor(siteIDs...),
		connector,
		maxGlobal,
		maxPerAdmin,
		time.Minute,
		time.Second,
	)
	defer m.Close()

	type openResult struct {
		adminID int64
		info    SessionInfo
		err     error
	}

	results := make(chan openResult, totalRequests)

	for i := 0; i < totalRequests; i++ {
		adminID := int64(100 + i%2)
		siteID := siteIDs[i]

		go func(admin int64, site string) {
			info, err := m.Open(context.Background(), admin, site)
			results <- openResult{
				adminID: admin,
				info:    info,
				err:     err,
			}
		}(adminID, siteID)
	}

	// Tunggu sampai lima koneksi berhasil mencapai connector.
	for i := 0; i < maxGlobal; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatalf("only %d requests reached connector", i)
		}
	}

	// Lepaskan semua koneksi yang tertahan.
	close(release)

	successCount := 0
	adminCounts := make(map[int64]int)

	for i := 0; i < totalRequests; i++ {
		select {
		case result := <-results:
			if result.err == nil {
				successCount++
				adminCounts[result.adminID]++

				if result.info.State != StateActive {
					t.Errorf(
						"expected ACTIVE session, got %s",
						result.info.State,
					)
				}
			} else if !errors.Is(result.err, ErrSessionLimitGlobal) &&
				!errors.Is(result.err, ErrSessionLimitAdmin) {
				t.Errorf("unexpected Open() error: %v", result.err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for concurrent Open() results")
		}
	}

	if successCount != maxGlobal {
		t.Errorf(
			"expected exactly %d successful sessions, got %d",
			maxGlobal,
			successCount,
		)
	}

	for adminID, count := range adminCounts {
		if count > maxPerAdmin {
			t.Errorf(
				"admin %d exceeded session limit: %d > %d",
				adminID,
				count,
				maxPerAdmin,
			)
		}
	}

	if successCount > maxGlobal {
		t.Errorf(
			"global session limit exceeded: %d > %d",
			successCount,
			maxGlobal,
		)
	}
}

func TestCloseSessionDuringConnection(t *testing.T) {
	entered := make(chan struct{})
	cancelObserved := make(chan struct{})

	var mu sync.Mutex
	calls := 0
	retryClient := newTestClient()

	connector := ConnectorFunc(func(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()

		if call == 1 {
			close(entered)
			<-ctx.Done()
			close(cancelObserved)
			return nil, ctx.Err()
		}

		return retryClient, nil
	})

	m := newTestManager(
		t,
		testResolverFor("SITE1"),
		connector,
		2,
		2,
		time.Minute,
		time.Second,
	)
	defer m.Close()

	openResult := make(chan error, 1)

	go func() {
		_, err := m.Open(context.Background(), 100, "SITE1")
		openResult <- err
	}()

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("connector was not entered")
	}

	// Ambil informasi sesi yang masih CONNECTING.
	sessions, err := m.List(100)
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected one connecting session, got %d", len(sessions))
	}
	if sessions[0].State != StateConnecting {
		t.Fatalf("expected CONNECTING, got %s", sessions[0].State)
	}

	// Tutup sesi ketika koneksi SSH masih berlangsung.
	if err := m.CloseSession(sessions[0].ID, 100); err != nil {
		t.Fatalf("CloseSession() error: %v", err)
	}

	// Pastikan context connector benar-benar dibatalkan.
	select {
	case <-cancelObserved:
	case <-time.After(time.Second):
		t.Fatal("connector did not observe context cancellation")
	}

	// Open lama tidak boleh mengaktifkan sesi yang sudah ditutup.
	select {
	case err := <-openResult:
		if !errors.Is(err, ErrSessionNotFound) {
			t.Fatalf("expected ErrSessionNotFound, got: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Open() did not finish after CloseSession()")
	}

	// Reservasi SITE1 harus sudah dilepaskan.
	info, err := m.Open(context.Background(), 100, "SITE1")
	if err != nil {
		t.Fatalf("retry Open() failed: %v", err)
	}
	if info.State != StateActive {
		t.Fatalf("expected ACTIVE, got %s", info.State)
	}
}
