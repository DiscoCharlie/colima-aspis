package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func testPolicy() Policy {
	return Policy{
		Version:               1,
		AllowedPullRegistries: []string{"123456789012.dkr.ecr.eu-west-1.amazonaws.com"},
		AllowedPushRegistries: []string{},
		DaemonProxyHosts: []string{
			"123456789012.dkr.ecr.eu-west-1.amazonaws.com",
			"prod-eu-west-1-starport-layer-bucket.s3.eu-west-1.amazonaws.com",
		},
		AllowedWorkspaceRoot: "/Users/alice/workspace",
		DeniedMountSubpaths:  []string{".aws", ".ssh", ".kube", ".docker"},
		DeniedEnvPatterns:    []string{"AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "GITHUB_TOKEN", "PROD_*"},
		AllowImageLoad:       false,
	}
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
	eng := NewEngine(testPolicy(), NewAuditor(&bytes.Buffer{}))

	// Normal container with approved private ECR image, workspace mount, named volume, bridge network.
	allow, reason, msg := eng.Evaluate(makeCreateReq(t, map[string]any{
		"Image": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/base/node:22",
		"Env":   []string{"NODE_ENV=development", "LOG_LEVEL=debug"},
		"HostConfig": map[string]any{
			"NetworkMode": "myproject_default",
			"Binds": []string{
				"/Users/alice/workspace/myservice:/app:rw",
				"pgdata:/var/lib/postgresql/data",
			},
			"Mounts": []map[string]any{
				{"Type": "bind", "Source": "/Users/alice/workspace/shared", "Target": "/shared"},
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

	// BuildKit gRPC and session routes.
	for _, route := range []string{"/v1.47/grpc", "/v1.47/session"} {
		allow, reason, _ = eng.Evaluate(authZRequest{
			RequestMethod: http.MethodPost,
			RequestURI:    route,
		})
		if !allow {
			t.Fatalf("expected %s allowed, got deny (%s)", route, reason)
		}
	}

	// Approved private ECR pull.
	allow, reason, msg = eng.Evaluate(authZRequest{
		RequestMethod: http.MethodPost,
		RequestURI:    "/v1.47/images/create?fromImage=123456789012.dkr.ecr.eu-west-1.amazonaws.com/base/alpine&tag=3.21",
	})
	if !allow {
		t.Fatalf("expected approved ECR pull allowed, got deny (%s): %s", reason, msg)
	}
}

func TestRuntimeEscapeControlsDenied(t *testing.T) {
	eng := NewEngine(testPolicy(), NewAuditor(&bytes.Buffer{}))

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
		{"seccomp unconfined", map[string]any{"SecurityOpt": []string{"seccomp=unconfined"}}, "disallowed_security_opt"},
		{"docker.sock bind", map[string]any{"Binds": []string{"/var/run/docker.sock:/var/run/docker.sock"}}, "docker_socket_mount"},
		{"home mount", map[string]any{"Binds": []string{"/Users/alice:/host"}}, "disallowed_mount"},
		{"aws mount", map[string]any{"Binds": []string{"/Users/alice/.aws:/root/.aws"}}, "disallowed_mount"},
		{"traversal mount", map[string]any{"Binds": []string{"/Users/alice/workspace/../.ssh:/root/.ssh"}}, "disallowed_mount"},
		{"nested sensitive mount", map[string]any{"Binds": []string{"/Users/alice/workspace/project/.AWS:/creds"}}, "sensitive_mount_denied"},
		{"structured home mount", map[string]any{"Mounts": []map[string]any{{"Type": "bind", "Source": "/Users/alice/.kube", "Target": "/kube"}}}, "disallowed_mount"},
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

func TestCredentialsAndExecDenied(t *testing.T) {
	eng := NewEngine(testPolicy(), NewAuditor(&bytes.Buffer{}))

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
	eng := NewEngine(testPolicy(), NewAuditor(&bytes.Buffer{}))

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
	p := testPolicy()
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
	eng := NewEngine(testPolicy(), NewAuditor(&auditBuf))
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
}

func TestBuildHardeningControls(t *testing.T) {
	eng := NewEngine(testPolicy(), NewAuditor(&bytes.Buffer{}))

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
	p := testPolicy()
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
