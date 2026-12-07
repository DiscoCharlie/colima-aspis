package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func testPolicy(t *testing.T) (Policy, string) {
	t.Helper()
	ws := filepath.Join(t.TempDir(), "workspace")
	if err := os.MkdirAll(filepath.Join(ws, "myservice"), 0o755); err != nil {
		t.Fatalf("mkdir workspace failed: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "shared"), 0o755); err != nil {
		t.Fatalf("mkdir shared failed: %v", err)
	}
	return Policy{
		Version:               1,
		AllowedPullRegistries: []string{"123456789012.dkr.ecr.eu-west-1.amazonaws.com"},
		AllowedPushRegistries: []string{},
		DaemonProxyHosts: []string{
			"123456789012.dkr.ecr.eu-west-1.amazonaws.com",
			"prod-eu-west-1-starport-layer-bucket.s3.eu-west-1.amazonaws.com",
		},
		AllowedWorkspaceRoot: ws,
		DeniedMountSubpaths:  []string{".aws", ".ssh", ".kube", ".docker"},
		DeniedEnvPatterns:    []string{"AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "GITHUB_TOKEN", "PROD_*"},
		AllowImageLoad:       false,
	}, ws
}

func makeCreateReq(t *testing.T, payload any) authZRequest {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	return authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/containers/create?name=dev-app",
		RequestBody:   b,
	}
}

func TestDeveloperWorkflowsAllowed(t *testing.T) {
	p, ws := testPolicy(t)
	eng := NewEngine(p, NewAuditor(&bytes.Buffer{}))

	// Normal container with approved private ECR image, real workspace mount, named volume, bridge network.
	allow, reason, msg := eng.Evaluate(makeCreateReq(t, map[string]any{
		"Image": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/base/node:22",
		"Env":   []string{"NODE_ENV=development", "LOG_LEVEL=debug"},
		"HostConfig": map[string]any{
			"NetworkMode": "myproject_default",
			"Binds": []string{
				filepath.Join(ws, "myservice") + ":/app:rw",
				filepath.Join(ws, "myservice", "new-subdir") + ":/data:rw",
				"pgdata:/var/lib/postgresql/data",
			},
			"Mounts": []map[string]any{
				{"Type": "bind", "Source": filepath.Join(ws, "shared"), "Target": "/shared"},
				{"Type": "volume", "Source": "redis_cache", "Target": "/data"},
				{"Type": "tmpfs", "Target": "/tmp"},
			},
		},
	}))
	if !allow {
		t.Fatalf("expected normal dev container allowed, got deny (%s): %s", reason, msg)
	}

	// Locally built image from docker build / docker compose up --build.
	allow, reason, msg = eng.Evaluate(makeCreateReq(t, map[string]any{
		"Image": "myservice-api:latest",
		"HostConfig": map[string]any{
			"Runtime": "sysbox-runc",
		},
	}))
	if !allow {
		t.Fatalf("expected locally built image allowed, got deny (%s): %s", reason, msg)
	}

	// Standard lifecycle, Compose, exec, archive, network, and local volume routes.
	createReq := makeCreateReq(t, map[string]any{
		"Image": "myapp:dev",
		"HostConfig": map[string]any{
			"Binds": []string{filepath.Join(ws, "myservice") + ":/app:rw"},
		},
	})
	eng.HandleResponse(authZRequest{
		RequestMethod:      http.MethodPost,
		RequestURI:         "/v1.47/containers/create?name=dev-app",
		RequestBody:        createReq.RequestBody,
		ResponseBody:       []byte(`{"Id":"abc123def4560000000000000000000000000000000000000000000000000000"}`),
		ResponseStatusCode: http.StatusCreated,
	})
	allowedCalls := []authZRequest{
		{RequestMethod: http.MethodHead, RequestURI: "/_ping"},
		{RequestMethod: http.MethodGet, RequestURI: "/v1.47/version"},
		{RequestMethod: http.MethodGet, RequestURI: "/v1.47/containers/json"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/containers/abc123def456/start"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/containers/dev-app/restart"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/containers/abc123def456/stop"},
		{RequestMethod: http.MethodGet, RequestURI: "/v1.47/containers/abc123def456/logs?stdout=1"},
		{RequestMethod: http.MethodPut, RequestURI: "/v1.47/containers/abc123def456/archive?path=/tmp"},
		{RequestMethod: http.MethodDelete, RequestURI: "/v1.47/containers/abc123def456"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/exec/exec1/start"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/auth"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/grpc"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/session"},
		{RequestMethod: http.MethodGet, RequestURI: "/v1.47/images/123456789012.dkr.ecr.eu-west-1.amazonaws.com/team/app:v1/json"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/images/create?fromImage=123456789012.dkr.ecr.eu-west-1.amazonaws.com/base/alpine&tag=3.21"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/networks/create", RequestBody: []byte(`{"Name":"proj_net","Driver":"bridge"}`)},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/volumes/create", RequestBody: []byte(`{"Name":"pgdata","Driver":"local"}`)},
	}
	for _, call := range allowedCalls {
		allow, reason, msg := eng.Evaluate(call)
		if !allow {
			t.Fatalf("expected %s %s allowed, got deny (%s): %s", call.RequestMethod, call.RequestURI, reason, msg)
		}
	}

	// Normal docker exec.
	execBody, _ := json.Marshal(map[string]any{"Cmd": []string{"sh"}, "Env": []string{"TERM=xterm"}})
	allow, reason, msg = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/containers/abc123/exec",
		RequestBody:   execBody,
	})
	if !allow {
		t.Fatalf("expected normal docker exec allowed, got deny (%s): %s", reason, msg)
	}
}

func TestRuntimeEscapeControlsDenied(t *testing.T) {
	p, ws := testPolicy(t)
	eng := NewEngine(p, NewAuditor(&bytes.Buffer{}))

	cases := []struct {
		name       string
		hostConfig map[string]any
		wantReason string
	}{
		{"privileged", map[string]any{"Privileged": true}, "privileged_container"},
		{"runc runtime bypass", map[string]any{"Runtime": "runc"}, "disallowed_runtime"},
		{"host pid", map[string]any{"PidMode": "host"}, "host_namespace"},
		{"host ipc", map[string]any{"IpcMode": "host"}, "host_namespace"},
		{"host uts", map[string]any{"UTSMode": "host"}, "host_namespace"},
		{"host net", map[string]any{"NetworkMode": "host"}, "host_namespace"},
		{"host userns", map[string]any{"UsernsMode": "host"}, "host_namespace"},
		{"host device", map[string]any{"Devices": []map[string]string{{"PathOnHost": "/dev/kmsg"}}}, "host_device"},
		{"cap add", map[string]any{"CapAdd": []string{"SYS_ADMIN"}}, "disallowed_capability"},
		{"masked paths empty unmask", map[string]any{"MaskedPaths": []string{}}, "disallowed_path_override"},
		{"readonly paths empty override", map[string]any{"ReadonlyPaths": []string{}}, "disallowed_path_override"},
		{"seccomp unconfined", map[string]any{"SecurityOpt": []string{"seccomp=unconfined"}}, "disallowed_security_opt"},
		{"docker.sock bind", map[string]any{"Binds": []string{"/var/run/docker.sock:/var/run/docker.sock"}}, "docker_socket_mount"},
		{"home mount", map[string]any{"Binds": []string{filepath.Dir(ws) + ":/host"}}, "disallowed_mount"},
		{"aws mount", map[string]any{"Binds": []string{filepath.Join(filepath.Dir(ws), ".aws") + ":/root/.aws"}}, "disallowed_mount"},
		{"traversal mount", map[string]any{"Binds": []string{ws + "/../.ssh:/root/.ssh"}}, "disallowed_mount"},
		{"nested sensitive mount", map[string]any{"Binds": []string{filepath.Join(ws, "myservice", ".AWS") + ":/creds"}}, "sensitive_mount_denied"},
		{"structured home mount", map[string]any{"Mounts": []map[string]any{{"Type": "bind", "Source": "/etc", "Target": "/host-etc"}}}, "disallowed_mount"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allow, reason, _ := eng.Evaluate(makeCreateReq(t, map[string]any{
				"Image":      "myapp:dev",
				"HostConfig": tc.hostConfig,
			}))
			if allow {
				t.Fatalf("expected %s to be denied", tc.name)
			}
			if reason != tc.wantReason {
				t.Fatalf("expected reason %q, got %q", tc.wantReason, reason)
			}
		})
	}
}

func TestNamedVolumeBindEscapeDenied(t *testing.T) {
	p, _ := testPolicy(t)
	eng := NewEngine(p, NewAuditor(&bytes.Buffer{}))

	// docker volume create --opt type=none --opt o=bind --opt device=/
	allow, reason, _ := eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/volumes/create",
		RequestBody:   []byte(`{"Name":"evil_bind","Driver":"local","DriverOpts":{"type":"none","o":"bind","device":"/"}}`),
	})
	if allow || reason != "disallowed_volume_opts" {
		t.Fatalf("expected disallowed_volume_opts, got allow=%v reason=%q", allow, reason)
	}

	// Custom volume driver.
	allow, reason, _ = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/volumes/create",
		RequestBody:   []byte(`{"Name":"evil_nfs","Driver":"vieux/sshfs"}`),
	})
	if allow || reason != "disallowed_volume_driver" {
		t.Fatalf("expected disallowed_volume_driver, got allow=%v reason=%q", allow, reason)
	}

	// Inline VolumeOptions bind escape on POST /containers/create.
	allow, reason, _ = eng.Evaluate(makeCreateReq(t, map[string]any{
		"Image": "myapp:dev",
		"HostConfig": map[string]any{
			"Mounts": []map[string]any{
				{
					"Type":   "volume",
					"Source": "inline_evil",
					"Target": "/host",
					"VolumeOptions": map[string]any{
						"DriverConfig": map[string]any{
							"Name":    "local",
							"Options": map[string]string{"type": "none", "o": "bind", "device": "/etc"},
						},
					},
				},
			},
		},
	}))
	if allow || reason != "disallowed_volume_opts" {
		t.Fatalf("expected inline disallowed_volume_opts, got allow=%v reason=%q", allow, reason)
	}

	// Inline custom volume driver on POST /containers/create.
	allow, reason, _ = eng.Evaluate(makeCreateReq(t, map[string]any{
		"Image": "myapp:dev",
		"HostConfig": map[string]any{
			"Mounts": []map[string]any{
				{
					"Type":   "volume",
					"Source": "inline_driver",
					"Target": "/host",
					"VolumeOptions": map[string]any{
						"DriverConfig": map[string]any{"Name": "nfs"},
					},
				},
			},
		},
	}))
	if allow || reason != "disallowed_volume_driver" {
		t.Fatalf("expected inline disallowed_volume_driver, got allow=%v reason=%q", allow, reason)
	}
}

func TestSymlinkEscapeIntoGuestDenied(t *testing.T) {
	p, ws := testPolicy(t)
	eng := NewEngine(p, NewAuditor(&bytes.Buffer{}))

	// Create symlinks inside ~/workspace targeting outside directories and dangling targets.
	escapeEtc := filepath.Join(ws, "escape-etc")
	if err := os.Symlink("/etc", escapeEtc); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}
	escapeDangling := filepath.Join(ws, "escape-dangling")
	if err := os.Symlink("/nonexistent/guest/secret", escapeDangling); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}
	escapeParent := filepath.Join(ws, "myservice", "linkdir")
	if err := os.Symlink("/tmp", escapeParent); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}

	cases := []struct {
		name   string
		source string
	}{
		{"direct symlink to /etc", escapeEtc},
		{"dangling symlink", escapeDangling},
		{"symlink ancestor directory", filepath.Join(escapeParent, "child")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allow, reason, _ := eng.Evaluate(makeCreateReq(t, map[string]any{
				"Image":      "myapp:dev",
				"HostConfig": map[string]any{"Binds": []string{tc.source + ":/mnt"}},
			}))
			if allow || reason != "symlink_mount_denied" {
				t.Fatalf("expected symlink_mount_denied for %s, got allow=%v reason=%q", tc.name, allow, reason)
			}
		})
	}

	// Symlinked workspace root itself must fail closed.
	symlinkRoot := filepath.Join(t.TempDir(), "workspace")
	if err := os.Symlink(ws, symlinkRoot); err != nil {
		t.Fatalf("symlink root failed: %v", err)
	}
	p.AllowedWorkspaceRoot = symlinkRoot
	eng.UpdatePolicy(p)
	allow, reason, _ := eng.Evaluate(makeCreateReq(t, map[string]any{
		"Image":      "myapp:dev",
		"HostConfig": map[string]any{"Binds": []string{symlinkRoot + ":/mnt"}},
	}))
	if allow || reason != "symlink_mount_denied" {
		t.Fatalf("expected symlink_mount_denied for symlinked workspace root, got allow=%v reason=%q", allow, reason)
	}
}

func TestCreateToStartTOCTOU(t *testing.T) {
	p, ws := testPolicy(t)
	stateFile := filepath.Join(t.TempDir(), "containers.json")
	eng := NewEngineWithState(p, NewAuditor(&bytes.Buffer{}), stateFile)

	swapDir := filepath.Join(ws, "swapdir")
	if err := os.MkdirAll(swapDir, 0o700); err != nil {
		t.Fatalf("mkdir swapdir failed: %v", err)
	}

	createReq := makeCreateReq(t, map[string]any{
		"Image": "myapp:dev",
		"Env":   []string{"APP_TOKEN=super-secret-value"},
		"HostConfig": map[string]any{
			"Binds": []string{swapDir + ":/app"},
		},
	})
	allow, reason, msg := eng.Evaluate(createReq)
	if !allow {
		t.Fatalf("expected create allowed before swap, got deny (%s): %s", reason, msg)
	}

	cid := "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff"
	eng.HandleResponse(authZRequest{
		RequestMethod:      http.MethodPost,
		RequestURI:         "/v1.47/containers/create?name=toctou-app",
		RequestBody:        createReq.RequestBody,
		ResponseBody:       []byte(`{"Id":"` + cid + `"}`),
		ResponseStatusCode: http.StatusCreated,
	})

	// Persisted store must NOT contain raw env values.
	persisted, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read persisted state failed: %v", err)
	}
	if bytes.Contains(persisted, []byte("super-secret-value")) {
		t.Fatalf("persisted container store leaked env value!")
	}

	// Reload into a fresh Engine instance to prove persistence across restarts.
	eng2 := NewEngineWithState(p, NewAuditor(&bytes.Buffer{}), stateFile)

	// Start succeeds while swapDir is still a real directory.
	allow, reason, msg = eng2.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/containers/" + cid[:12] + "/start",
	})
	if !allow {
		t.Fatalf("expected start allowed before swap, got deny (%s): %s", reason, msg)
	}

	// Untracked container start fails closed.
	allow, reason, _ = eng2.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/containers/deadbeef0000/start",
	})
	if allow || reason != "untracked_container_start" {
		t.Fatalf("expected untracked_container_start, got allow=%v reason=%q", allow, reason)
	}

	// TOCTOU attack: swap real directory for symlink to /etc between create and start!
	if err := os.RemoveAll(swapDir); err != nil {
		t.Fatalf("remove swapdir failed: %v", err)
	}
	if err := os.Symlink("/etc", swapDir); err != nil {
		t.Fatalf("symlink swap failed: %v", err)
	}

	for _, action := range []string{"start", "restart"} {
		allow, reason, _ = eng2.Evaluate(authZRequest{
			RequestMethod: http.MethodPost,
			RequestURI:    "/v1.47/containers/toctou-app/" + action,
		})
		if allow || reason != "symlink_mount_denied" {
			t.Fatalf("expected symlink_mount_denied on %s after TOCTOU swap, got allow=%v reason=%q", action, allow, reason)
		}
	}

	// Restore real dir, tighten policy env denylist, and verify start re-checks current policy.
	_ = os.Remove(swapDir)
	_ = os.MkdirAll(swapDir, 0o700)
	p.DeniedEnvPatterns = append(p.DeniedEnvPatterns, "APP_TOKEN")
	eng2.UpdatePolicy(p)
	allow, reason, _ = eng2.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/containers/toctou-app/start",
	})
	if allow || reason != "denied_env_var" {
		t.Fatalf("expected denied_env_var after policy tightening, got allow=%v reason=%q", allow, reason)
	}

	// Rename + delete lifecycle tracking.
	eng2.HandleResponse(authZRequest{
		RequestMethod:      http.MethodPost,
		RequestURI:         "/v1.47/containers/toctou-app/rename?name=renamed-app",
		ResponseStatusCode: http.StatusNoContent,
	})
	eng2.HandleResponse(authZRequest{
		RequestMethod:      http.MethodDelete,
		RequestURI:         "/v1.47/containers/renamed-app",
		ResponseStatusCode: http.StatusNoContent,
	})
	// Prune removes deleted containers from ContainerStore.
	cid2 := "aaaa222233334444555566667777888899990000aaaabbbbccccddddeeeeffff"
	eng2.HandleResponse(authZRequest{
		RequestMethod:      http.MethodPost,
		RequestURI:         "/v1.47/containers/create?name=prune-me",
		RequestBody:        createReq.RequestBody,
		ResponseBody:       []byte(`{"Id":"` + cid2 + `"}`),
		ResponseStatusCode: http.StatusCreated,
	})
	eng2.HandleResponse(authZRequest{
		RequestMethod:      http.MethodPost,
		RequestURI:         "/v1.47/containers/prune",
		ResponseBody:       []byte(`{"ContainersDeleted":["` + cid2 + `"]}`),
		ResponseStatusCode: http.StatusOK,
	})
	allow, reason, _ = eng2.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/containers/prune-me/start",
	})
	if allow || reason != "untracked_container_start" {
		t.Fatalf("expected untracked_container_start after prune, got allow=%v reason=%q", allow, reason)
	}
}

func TestFailClosedDefaultDenyRoutes(t *testing.T) {
	p, _ := testPolicy(t)
	eng := NewEngine(p, NewAuditor(&bytes.Buffer{}))

	deniedRoutes := []authZRequest{
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/plugins/pull?remote=evil/plugin"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/plugins/evil/enable"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/swarm/init"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/services/create"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/secrets/create"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/configs/create"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/containers/abc123/commit"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/containers/abc123/update"},
		{RequestMethod: http.MethodGet, RequestURI: "/v1.47/images/get?names=myapp"},
		{RequestMethod: http.MethodPost, RequestURI: "/v1.47/future/unknown-endpoint"},
	}
	for _, req := range deniedRoutes {
		allow, reason, _ := eng.Evaluate(req)
		if allow || reason != "route_denied" {
			t.Fatalf("expected route_denied for %s %s, got allow=%v reason=%q", req.RequestMethod, req.RequestURI, allow, reason)
		}
	}

	// Disallowed network drivers (host, macvlan, ipvlan).
	for _, driver := range []string{"host", "macvlan", "ipvlan"} {
		allow, reason, _ := eng.Evaluate(authZRequest{
			RequestMethod: http.MethodPost,
			RequestURI:    "/v1.47/networks/create",
			RequestBody:   []byte(`{"Name":"badnet","Driver":"` + driver + `"}`),
		})
		if allow || reason != "disallowed_network_driver" {
			t.Fatalf("expected disallowed_network_driver for %s, got allow=%v reason=%q", driver, allow, reason)
		}
	}
}

func TestCredentialsAndExecDenied(t *testing.T) {
	p, _ := testPolicy(t)
	eng := NewEngine(p, NewAuditor(&bytes.Buffer{}))

	allow, reason, _ := eng.Evaluate(makeCreateReq(t, map[string]any{
		"Image": "myapp:dev",
		"Env":   []string{"AWS_SECRET_ACCESS_KEY=supersecret"},
	}))
	if allow || reason != "denied_env_var" {
		t.Fatalf("expected denied_env_var, got allow=%v reason=%q", allow, reason)
	}

	allow, reason, _ = eng.Evaluate(makeCreateReq(t, map[string]any{
		"Image": "myapp:dev",
		"Env":   []string{"prod_api_token=secret"},
	}))
	if allow || reason != "denied_env_var" {
		t.Fatalf("expected wildcard pattern denied_env_var, got allow=%v reason=%q", allow, reason)
	}

	execPriv, _ := json.Marshal(map[string]any{"Privileged": true})
	allow, reason, _ = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/containers/abc123/exec",
		RequestBody:   execPriv,
	})
	if allow || reason != "privileged_exec" {
		t.Fatalf("expected privileged_exec, got allow=%v reason=%q", allow, reason)
	}

	execEnv, _ := json.Marshal(map[string]any{"Env": []string{"GITHUB_TOKEN=ghp_123"}})
	allow, reason, _ = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/containers/abc123/exec",
		RequestBody:   execEnv,
	})
	if allow || reason != "denied_env_var" {
		t.Fatalf("expected denied_env_var on exec, got allow=%v reason=%q", allow, reason)
	}
}

func TestRegistryPullAndPushControls(t *testing.T) {
	p, _ := testPolicy(t)
	eng := NewEngine(p, NewAuditor(&bytes.Buffer{}))

	deniedPulls := []string{
		"/v1.47/images/create?fromImage=alpine&tag=latest",
		"/v1.47/images/create?fromImage=docker.io/library/ubuntu&tag=24.04",
		"/v1.47/images/create?fromImage=ghcr.io/org/tool&tag=v1",
		"/v1.47/images/create?fromSrc=https://example.com/root.tar",
	}
	for _, uri := range deniedPulls {
		allow, _, _ := eng.Evaluate(authZRequest{RequestMethod: http.MethodPost, RequestURI: uri})
		if allow {
			t.Fatalf("expected pull %s to be denied", uri)
		}
	}

	// docker load disabled by default.
	allow, reason, _ := eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/images/load",
	})
	if allow || reason != "image_load_denied" {
		t.Fatalf("expected image_load_denied, got allow=%v reason=%q", allow, reason)
	}

	// Pushing to Docker Hub (implicit or explicit) is always denied.
	deniedPushes := []string{
		"/v1.47/images/myuser/secret-app/push",
		"/v1.47/images/docker.io/myuser/secret-app/push",
		"/v1.47/images/ghcr.io/myuser/secret-app/push",
		"/v1.47/images/123456789012.dkr.ecr.eu-west-1.amazonaws.com/team/app/push",
	}
	for _, uri := range deniedPushes {
		allow, _, _ := eng.Evaluate(authZRequest{RequestMethod: http.MethodPost, RequestURI: uri})
		if allow {
			t.Fatalf("expected push %s to be denied", uri)
		}
	}

	// Even when private push prefix is configured, Docker Hub stays denied.
	p.AllowedPushRegistries = []string{"123456789012.dkr.ecr.eu-west-1.amazonaws.com/dev"}
	eng.UpdatePolicy(p)

	allow, _, _ = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/images/123456789012.dkr.ecr.eu-west-1.amazonaws.com/dev/service/push",
	})
	if !allow {
		t.Fatalf("expected configured private push prefix to be allowed")
	}

	allow, reason, _ = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/images/myuser/leak/push",
	})
	if allow || reason != "public_push_denied" {
		t.Fatalf("expected public_push_denied, got allow=%v reason=%q", allow, reason)
	}
}

func TestDaemonProxyAllowAndDeny(t *testing.T) {
	var auditBuf bytes.Buffer
	p, _ := testPolicy(t)
	eng := NewEngine(p, NewAuditor(&auditBuf))
	handler := eng.daemonProxyHandler()

	// Unapproved host -> 403.
	req := httptest.NewRequest(http.MethodConnect, "https://registry-1.docker.io:443", nil)
	req.Host = "registry-1.docker.io:443"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unapproved proxy host, got %d", rec.Code)
	}

	// Non-443 port -> 403.
	req = httptest.NewRequest(http.MethodConnect, "https://123456789012.dkr.ecr.eu-west-1.amazonaws.com:80", nil)
	req.Host = "123456789012.dkr.ecr.eu-west-1.amazonaws.com:80"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-443 port, got %d", rec.Code)
	}

	// Plain GET -> 405.
	req = httptest.NewRequest(http.MethodGet, "http://123456789012.dkr.ecr.eu-west-1.amazonaws.com/", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for non-CONNECT method, got %d", rec.Code)
	}

	// DNS rebinding / SSRF protection: approved hostname resolving to loopback, link-local,
	// multicast, or the VM host gateway must be denied with 403.
	eng.hostGateway = net.ParseIP("192.168.5.2")
	for _, badIP := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "224.0.0.1", "192.168.5.2"} {
		ip := net.ParseIP(badIP)
		eng.resolveIPs = func(_ context.Context, _ string) ([]net.IP, error) {
			return []net.IP{ip}, nil
		}
		req := httptest.NewRequest(http.MethodConnect, "https://123456789012.dkr.ecr.eu-west-1.amazonaws.com:443", nil)
		req.Host = "123456789012.dkr.ecr.eu-west-1.amazonaws.com:443"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 when approved host resolves to %s, got %d", badIP, rec.Code)
		}
	}
}

func TestBuildHardeningControls(t *testing.T) {
	p, _ := testPolicy(t)
	eng := NewEngine(p, NewAuditor(&bytes.Buffer{}))

	// Normal BuildKit session (filesync + registry auth) is allowed.
	allow, reason, msg := eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/session",
		RequestHeaders: map[string]string{
			"X-Docker-Expose-Session-Grpc-Method": "/moby.filesync.v1.FileSync/DiffCopy,/moby.filesync.v1.Auth/Credentials",
		},
	})
	if !allow {
		t.Fatalf("expected standard BuildKit session allowed, got deny (%s): %s", reason, msg)
	}

	// BuildKit SSH forwarding (--ssh) is always denied.
	allow, reason, _ = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/session",
		RequestHeaders: map[string]string{
			"x-docker-expose-session-grpc-method": "/moby.filesync.v1.FileSync/DiffCopy,/moby.sshforward.v1.SSH/ForwardAgent",
		},
	})
	if allow || reason != "build_ssh_forwarding_denied" {
		t.Fatalf("expected build_ssh_forwarding_denied, got allow=%v reason=%q", allow, reason)
	}

	// BuildKit host secret streaming (--secret) is denied by default.
	allow, reason, _ = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/session",
		RequestHeaders: map[string]string{
			"X-Docker-Expose-Session-Grpc-Method": "/moby.buildkit.secrets.v1.Secrets/GetSecret",
		},
	})
	if allow || reason != "build_secrets_denied" {
		t.Fatalf("expected build_secrets_denied, got allow=%v reason=%q", allow, reason)
	}

	// Legacy builder (DOCKER_BUILDKIT=0) is denied by default.
	allow, reason, _ = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/build?t=myapp:dev",
	})
	if allow || reason != "legacy_build_denied" {
		t.Fatalf("expected legacy_build_denied, got allow=%v reason=%q", allow, reason)
	}

	// When legacy builder is explicitly enabled, unsafe flags and secret build args stay blocked.
	p.AllowLegacyBuild = true
	p.AllowBuildSecrets = true
	eng.UpdatePolicy(p)

	allow, reason, msg = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/build?t=myapp:dev&buildargs=%7B%22APP_ENV%22%3A%22dev%22%7D",
	})
	if !allow {
		t.Fatalf("expected clean legacy build allowed when enabled, got deny (%s): %s", reason, msg)
	}

	for _, tc := range []struct {
		uri        string
		wantReason string
	}{
		{"/v1.47/build?remote=https://example.com/repo.git", "remote_build_context_denied"},
		{"/v1.47/build?networkmode=host", "host_namespace"},
		{"/v1.47/build?securityopt=seccomp=unconfined", "disallowed_security_opt"},
		{"/v1.47/build?buildargs=%7B%22AWS_SECRET_ACCESS_KEY%22%3A%22x%22%7D", "denied_build_arg"},
	} {
		allow, reason, _ := eng.Evaluate(authZRequest{RequestMethod: http.MethodPost, RequestURI: tc.uri})
		if allow || reason != tc.wantReason {
			t.Fatalf("uri %s: expected %q, got allow=%v reason=%q", tc.uri, tc.wantReason, allow, reason)
		}
	}

	// Even with AllowBuildSecrets enabled, SSH forwarding remains hard-blocked.
	allow, reason, _ = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/session",
		RequestHeaders: map[string]string{
			"X-Docker-Expose-Session-Grpc-Method": "/moby.sshforward.v1.SSH/CheckAgent",
		},
	})
	if allow || reason != "build_ssh_forwarding_denied" {
		t.Fatalf("expected SSH forwarding still blocked, got allow=%v reason=%q", allow, reason)
	}
}
