// Aspis Docker Engine Authorization Plugin and daemon-only HTTPS CONNECT proxy.
// Zero third-party dependencies (Go standard library only) for easy security auditing.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultPolicyPath = "/etc/aspis/policy.json"
	defaultPluginSock = "/run/docker/plugins/aspis-authz.sock"
	defaultProxyAddr  = "127.0.0.1:3128"
	defaultStatePath  = "/var/lib/aspis-authz/containers.json"
)

var (
	apiVersionPrefix = regexp.MustCompile(`^/v[0-9]+(?:\.[0-9]+)?`)

	// Strict route allowlist patterns (fail-closed default deny).
	containerIDPattern     = regexp.MustCompile(`^/containers/([^/]+)$`)
	containerGetPattern    = regexp.MustCompile(`^/containers/[^/]+/(json|logs|top|stats|changes|archive)$`)
	containerArchivePath   = regexp.MustCompile(`^/containers/[^/]+/archive$`)
	containerStartPattern  = regexp.MustCompile(`^/containers/([^/]+)/(start|restart)$`)
	containerRenamePattern = regexp.MustCompile(`^/containers/([^/]+)/rename$`)
	containerPostAction    = regexp.MustCompile(`^/containers/[^/]+/(stop|kill|pause|unpause|wait|attach|resize|rename)$`)
	containerExecPattern   = regexp.MustCompile(`^/containers/[^/]+/exec$`)
	execGetPattern         = regexp.MustCompile(`^/exec/[^/]+/json$`)
	execPostPattern        = regexp.MustCompile(`^/exec/[^/]+/(start|resize)$`)
	imageGetPattern        = regexp.MustCompile(`^/images/.+/(json|history)$`)
	imageTagPattern        = regexp.MustCompile(`^/images/.+/tag$`)
	imagePushPattern       = regexp.MustCompile(`^/images/(.+)/push$`)
	imageDeletePattern     = regexp.MustCompile(`^/images/.+$`)
	networkIDPattern       = regexp.MustCompile(`^/networks/[^/]+$`)
	networkPostAction      = regexp.MustCompile(`^/networks/[^/]+/(connect|disconnect)$`)
	volumeNamePattern      = regexp.MustCompile(`^/volumes/[^/]+$`)
	validVolumeNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

	publicDockerHub = map[string]bool{
		"docker.io":               true,
		"index.docker.io":         true,
		"registry-1.docker.io":    true,
		"registry.hub.docker.com": true,
	}
)

// Policy is written to /etc/aspis/policy.json by the host supervisor from Jamf forced preferences.
type Policy struct {
	Version               int      `json:"version"`
	AllowedPullRegistries []string `json:"allowedPullRegistries"`
	AllowedPushRegistries []string `json:"allowedPushRegistries"`
	DaemonProxyHosts      []string `json:"daemonProxyHosts"`
	AllowedWorkspaceRoot  string   `json:"allowedWorkspaceRoot"`
	DeniedMountSubpaths   []string `json:"deniedMountSubpaths"`
	DeniedEnvPatterns     []string `json:"deniedEnvPatterns"`
	AllowImageLoad        bool     `json:"allowImageLoad"`
	AllowLegacyBuild      bool     `json:"allowLegacyBuild"`
	AllowBuildSecrets     bool     `json:"allowBuildSecrets"`
}

type authZRequest struct {
	User               string            `json:"User"`
	RequestMethod      string            `json:"RequestMethod"`
	RequestURI         string            `json:"RequestUri"`
	RequestBody        []byte            `json:"RequestBody"`
	RequestHeaders     map[string]string `json:"RequestHeaders"`
	ResponseBody       []byte            `json:"ResponseBody"`
	ResponseStatusCode int               `json:"ResponseStatusCode"`
}

type authZResponse struct {
	Allow bool   `json:"Allow"`
	Msg   string `json:"Msg,omitempty"`
	Err   string `json:"Err,omitempty"`
}

type containerCreateRequest struct {
	Image      string     `json:"Image"`
	Env        []string   `json:"Env"`
	HostConfig hostConfig `json:"HostConfig"`
}

type hostConfig struct {
	Privileged        bool              `json:"Privileged"`
	Runtime           string            `json:"Runtime"`
	PidMode           string            `json:"PidMode"`
	IpcMode           string            `json:"IpcMode"`
	UTSMode           string            `json:"UTSMode"`
	NetworkMode       string            `json:"NetworkMode"`
	UsernsMode        string            `json:"UsernsMode"`
	CgroupnsMode      string            `json:"CgroupnsMode"`
	Binds             []string          `json:"Binds"`
	Mounts            []mountSpec       `json:"Mounts"`
	Devices           []json.RawMessage `json:"Devices"`
	DeviceRequests    []json.RawMessage `json:"DeviceRequests"`
	DeviceCgroupRules []string          `json:"DeviceCgroupRules"`
	CapAdd            []string          `json:"CapAdd"`
	SecurityOpt       []string          `json:"SecurityOpt"`
	MaskedPaths       *[]string         `json:"MaskedPaths,omitempty"`
	ReadonlyPaths     *[]string         `json:"ReadonlyPaths,omitempty"`
}

type mountSpec struct {
	Type          string         `json:"Type"`
	Source        string         `json:"Source"`
	Target        string         `json:"Target"`
	VolumeOptions *volumeOptions `json:"VolumeOptions,omitempty"`
}

type volumeOptions struct {
	DriverConfig *volumeDriverConfig `json:"DriverConfig,omitempty"`
}

type volumeDriverConfig struct {
	Name    string            `json:"Name"`
	Options map[string]string `json:"Options"`
}

type volumeCreateRequest struct {
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	DriverOpts map[string]string `json:"DriverOpts"`
}

type networkCreateRequest struct {
	Name   string `json:"Name"`
	Driver string `json:"Driver"`
}

type execCreateRequest struct {
	Privileged bool     `json:"Privileged"`
	Env        []string `json:"Env"`
}

type auditEvent struct {
	Timestamp string `json:"ts"`
	Component string `json:"component"`
	Event     string `json:"event"`
	Decision  string `json:"decision"`
	Reason    string `json:"reason,omitempty"`
	Method    string `json:"method,omitempty"`
	Path      string `json:"path,omitempty"`
	Target    string `json:"target,omitempty"`
}

type Auditor struct {
	mu  sync.Mutex
	out io.Writer
}

func NewAuditor(w io.Writer) *Auditor {
	return &Auditor{out: w}
}

func (a *Auditor) Emit(ev auditEvent) {
	ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.out.Write(append(data, '\n'))
}

type containerRecord struct {
	ID         string          `json:"id"`
	Name       string          `json:"name,omitempty"`
	CreateBody json.RawMessage `json:"createBody"`
}

// ContainerStore tracks sanitized container create payloads (env keys only, no values)
// so POST /containers/{id}/start and /restart re-validate bind mounts against guest symlinks
// and current policy, closing the create-to-start TOCTOU window.
type ContainerStore struct {
	mu        sync.RWMutex
	statePath string
	records   map[string]containerRecord
}

func NewContainerStore(statePath string) *ContainerStore {
	s := &ContainerStore{
		statePath: statePath,
		records:   make(map[string]containerRecord),
	}
	if statePath != "" {
		if data, err := os.ReadFile(statePath); err == nil {
			var loaded map[string]containerRecord
			if json.Unmarshal(data, &loaded) == nil && loaded != nil {
				s.records = loaded
			}
		}
	}
	return s
}

func sanitizeCreateBody(raw []byte) ([]byte, bool) {
	var cfg containerCreateRequest
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, false
	}
	// Strip environment variable values before storing so no secrets are persisted.
	keysOnly := make([]string, 0, len(cfg.Env))
	for _, entry := range cfg.Env {
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			keysOnly = append(keysOnly, entry[:idx]+"=")
		} else {
			keysOnly = append(keysOnly, entry)
		}
	}
	cfg.Env = keysOnly
	sanitized, err := json.Marshal(cfg)
	if err != nil {
		return nil, false
	}
	return sanitized, true
}

func (s *ContainerStore) persistLocked() {
	if s.statePath == "" {
		return
	}
	data, err := json.Marshal(s.records)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.statePath), 0o700); err != nil {
		return
	}
	tmp := s.statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, s.statePath)
}

func (s *ContainerStore) Record(id, name string, rawCreateBody []byte) {
	id = strings.ToLower(strings.TrimSpace(id))
	name = strings.TrimPrefix(strings.TrimSpace(name), "/")
	if id == "" {
		return
	}
	sanitized, ok := sanitizeCreateBody(rawCreateBody)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[id] = containerRecord{
		ID:         id,
		Name:       name,
		CreateBody: sanitized,
	}
	s.persistLocked()
}

func (s *ContainerStore) resolveIDLocked(ref string) (string, bool) {
	clean := strings.TrimPrefix(strings.TrimSpace(ref), "/")
	if clean == "" {
		return "", false
	}
	lower := strings.ToLower(clean)
	if _, ok := s.records[lower]; ok {
		return lower, true
	}
	for id, rec := range s.records {
		if rec.Name != "" && rec.Name == clean {
			return id, true
		}
	}
	var match string
	for id := range s.records {
		if strings.HasPrefix(id, lower) {
			if match != "" {
				return "", false // ambiguous prefix
			}
			match = id
		}
	}
	return match, match != ""
}

func (s *ContainerStore) Lookup(ref string) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.resolveIDLocked(ref)
	if !ok {
		return nil, false
	}
	rec := s.records[id]
	cp := make([]byte, len(rec.CreateBody))
	copy(cp, rec.CreateBody)
	return cp, true
}

func (s *ContainerStore) Rename(ref, newName string) {
	newName = strings.TrimPrefix(strings.TrimSpace(newName), "/")
	if newName == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.resolveIDLocked(ref)
	if !ok {
		return
	}
	rec := s.records[id]
	rec.Name = newName
	s.records[id] = rec
	s.persistLocked()
}

func (s *ContainerStore) Delete(ref string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.resolveIDLocked(ref)
	if !ok {
		return
	}
	delete(s.records, id)
	s.persistLocked()
}

type Engine struct {
	mu          sync.RWMutex
	policy      Policy
	auditor     *Auditor
	store       *ContainerStore
	resolveIPs  func(ctx context.Context, host string) ([]net.IP, error)
	hostGateway net.IP
}

func defaultResolveIPs(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// detectDefaultGatewayIP reads the Linux IPv4 default gateway from /proc/net/route.
func detectDefaultGatewayIP() net.IP {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		gwHex, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil {
			continue
		}
		// /proc/net/route encodes IPv4 addresses in host (little-endian on arm64/amd64) byte order.
		return net.IPv4(byte(gwHex), byte(gwHex>>8), byte(gwHex>>16), byte(gwHex>>24))
	}
	return nil
}

func isDisallowedProxyIP(ip, hostGateway net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	if hostGateway != nil && ip.Equal(hostGateway) {
		return true
	}
	return false
}

func NewEngine(p Policy, auditor *Auditor) *Engine {
	return NewEngineWithState(p, auditor, "")
}

func NewEngineWithState(p Policy, auditor *Auditor, statePath string) *Engine {
	return &Engine{
		policy:      normalizePolicy(p),
		auditor:     auditor,
		store:       NewContainerStore(statePath),
		resolveIPs:  defaultResolveIPs,
		hostGateway: detectDefaultGatewayIP(),
	}
}

func normalizePolicy(p Policy) Policy {
	p.AllowedWorkspaceRoot = strings.TrimRight(path.Clean(p.AllowedWorkspaceRoot), "/")
	if p.AllowedWorkspaceRoot == "." || p.AllowedWorkspaceRoot == "" {
		p.AllowedWorkspaceRoot = ""
	}
	for i, s := range p.AllowedPullRegistries {
		p.AllowedPullRegistries[i] = strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "/"))
	}
	for i, s := range p.AllowedPushRegistries {
		p.AllowedPushRegistries[i] = strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "/"))
	}
	for i, s := range p.DaemonProxyHosts {
		p.DaemonProxyHosts[i] = strings.ToLower(strings.TrimSpace(s))
	}
	for i, s := range p.DeniedMountSubpaths {
		p.DeniedMountSubpaths[i] = strings.ToLower(strings.Trim(strings.TrimSpace(s), "/"))
	}
	for i, s := range p.DeniedEnvPatterns {
		p.DeniedEnvPatterns[i] = strings.ToUpper(strings.TrimSpace(s))
	}
	return p
}

func (e *Engine) Policy() Policy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy
}

func (e *Engine) UpdatePolicy(p Policy) {
	e.mu.Lock()
	e.policy = normalizePolicy(p)
	e.mu.Unlock()
}

func loadPolicy(policyPath string) (Policy, error) {
	data, err := os.ReadFile(policyPath)
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return Policy{}, err
	}
	if p.Version != 1 {
		return Policy{}, fmt.Errorf("unsupported policy version: %d", p.Version)
	}
	if len(p.AllowedPullRegistries) == 0 {
		return Policy{}, errors.New("allowedPullRegistries must not be empty")
	}
	if len(p.DaemonProxyHosts) == 0 {
		return Policy{}, errors.New("daemonProxyHosts must not be empty")
	}
	return normalizePolicy(p), nil
}

func stripAPIVersion(rawPath string) string {
	stripped := apiVersionPrefix.ReplaceAllString(rawPath, "")
	if stripped == "" {
		return "/"
	}
	return stripped
}

// Evaluate inspects a Docker Engine API request using a strict fail-closed route allowlist.
func (e *Engine) Evaluate(req authZRequest) (bool, string, string) {
	p := e.Policy()
	method := strings.ToUpper(strings.TrimSpace(req.RequestMethod))
	parsed, err := url.ParseRequestURI(req.RequestURI)
	if err != nil {
		return false, "invalid_uri", "aspis: invalid Docker API request URI"
	}
	route := stripAPIVersion(parsed.Path)

	switch {
	// Health, metadata, and registry login.
	case (method == http.MethodGet || method == http.MethodHead) &&
		(route == "/_ping" || route == "/version" || route == "/info" || route == "/events" || route == "/system/df"):
		return true, "", ""
	case method == http.MethodPost && route == "/auth":
		return true, "", ""

	// Containers.
	case method == http.MethodGet && route == "/containers/json":
		return true, "", ""
	case method == http.MethodPost && route == "/containers/create":
		return evaluateContainerCreate(p, req.RequestBody)
	case method == http.MethodPost && route == "/containers/prune":
		return true, "", ""
	case method == http.MethodGet && containerGetPattern.MatchString(route):
		return true, "", ""
	case (method == http.MethodHead || method == http.MethodPut) && containerArchivePath.MatchString(route):
		return true, "", ""
	case method == http.MethodPost && containerStartPattern.MatchString(route):
		matches := containerStartPattern.FindStringSubmatch(route)
		ref, err := url.PathUnescape(matches[1])
		if err != nil || ref == "" {
			return false, "invalid_container_ref", "aspis: invalid container reference"
		}
		return e.evaluateContainerStart(p, ref)
	case method == http.MethodPost && containerPostAction.MatchString(route):
		return true, "", ""
	case method == http.MethodPost && containerExecPattern.MatchString(route):
		return evaluateExecCreate(p, req.RequestBody)
	case method == http.MethodDelete && containerIDPattern.MatchString(route):
		return true, "", ""

	// Exec.
	case method == http.MethodGet && execGetPattern.MatchString(route):
		return true, "", ""
	case method == http.MethodPost && execPostPattern.MatchString(route):
		return true, "", ""

	// Images.
	case method == http.MethodGet && (route == "/images/json" || imageGetPattern.MatchString(route)):
		return true, "", ""
	case method == http.MethodPost && route == "/images/create":
		return evaluateImageCreate(p, parsed.Query())
	case method == http.MethodPost && route == "/images/prune":
		return true, "", ""
	case method == http.MethodPost && route == "/images/load":
		if !p.AllowImageLoad {
			return false, "image_load_denied", "aspis: docker load is disabled by policy; pull from an approved registry"
		}
		return true, "", ""
	case method == http.MethodPost && imageTagPattern.MatchString(route):
		return true, "", ""
	case method == http.MethodPost && imagePushPattern.MatchString(route):
		matches := imagePushPattern.FindStringSubmatch(route)
		imageName, err := url.PathUnescape(matches[1])
		if err != nil || imageName == "" {
			return false, "invalid_push_target", "aspis: invalid image push target"
		}
		return evaluateImagePush(p, imageName)
	case method == http.MethodDelete && imageDeletePattern.MatchString(route):
		return true, "", ""

	// BuildKit and legacy build.
	case method == http.MethodPost && route == "/session":
		return evaluateBuildSession(p, req.RequestHeaders)
	case method == http.MethodPost && route == "/grpc":
		return true, "", ""
	case method == http.MethodPost && route == "/build":
		return evaluateLegacyBuild(p, parsed.Query())
	case method == http.MethodPost && route == "/build/prune":
		return true, "", ""

	// Networks (bridge/null only; host/macvlan/ipvlan/overlay denied).
	case method == http.MethodGet && (route == "/networks" || networkIDPattern.MatchString(route)):
		return true, "", ""
	case method == http.MethodPost && route == "/networks/create":
		return evaluateNetworkCreate(req.RequestBody)
	case method == http.MethodPost && (route == "/networks/prune" || networkPostAction.MatchString(route)):
		return true, "", ""
	case method == http.MethodDelete && networkIDPattern.MatchString(route):
		return true, "", ""

	// Volumes (local driver with empty DriverOpts only; blocks named-volume bind escapes).
	case method == http.MethodGet && (route == "/volumes" || volumeNamePattern.MatchString(route)):
		return true, "", ""
	case method == http.MethodPost && route == "/volumes/create":
		return evaluateVolumeCreate(req.RequestBody)
	case method == http.MethodPost && route == "/volumes/prune":
		return true, "", ""
	case method == http.MethodDelete && volumeNamePattern.MatchString(route):
		return true, "", ""

	// Fail closed: reject plugins, swarm, services, secrets, configs, container commit/update, and unknown routes.
	default:
		return false, "route_denied", fmt.Sprintf("aspis: Docker API route %s %s is not permitted by policy", method, route)
	}
}

func (e *Engine) evaluateContainerStart(p Policy, ref string) (bool, string, string) {
	savedBody, ok := e.store.Lookup(ref)
	if !ok {
		return false, "untracked_container_start", "aspis: cannot start untracked container; recreate it through the managed endpoint"
	}
	return evaluateContainerCreate(p, savedBody)
}

func (e *Engine) HandleResponse(req authZRequest) {
	if req.ResponseStatusCode < 200 || req.ResponseStatusCode >= 300 {
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.RequestMethod))
	parsed, err := url.ParseRequestURI(req.RequestURI)
	if err != nil {
		return
	}
	route := stripAPIVersion(parsed.Path)

	switch {
	case method == http.MethodPost && route == "/containers/create":
		var resp struct {
			ID string `json:"Id"`
		}
		if err := json.Unmarshal(req.ResponseBody, &resp); err == nil && resp.ID != "" {
			e.store.Record(resp.ID, parsed.Query().Get("name"), req.RequestBody)
		}
	case method == http.MethodPost && containerRenamePattern.MatchString(route):
		matches := containerRenamePattern.FindStringSubmatch(route)
		if ref, err := url.PathUnescape(matches[1]); err == nil && ref != "" {
			e.store.Rename(ref, parsed.Query().Get("name"))
		}
	case method == http.MethodDelete && containerIDPattern.MatchString(route):
		matches := containerIDPattern.FindStringSubmatch(route)
		if ref, err := url.PathUnescape(matches[1]); err == nil && ref != "" {
			e.store.Delete(ref)
		}
	case method == http.MethodPost && route == "/containers/prune":
		var resp struct {
			ContainersDeleted []string `json:"ContainersDeleted"`
		}
		if err := json.Unmarshal(req.ResponseBody, &resp); err == nil {
			for _, id := range resp.ContainersDeleted {
				e.store.Delete(id)
			}
		}
	}
}

func evaluateVolumeCreate(body []byte) (bool, string, string) {
	if len(strings.TrimSpace(string(body))) == 0 {
		return true, "", ""
	}
	var cfg volumeCreateRequest
	if err := json.Unmarshal(body, &cfg); err != nil {
		return false, "invalid_request_body", "aspis: could not parse volume create payload"
	}
	driver := strings.ToLower(strings.TrimSpace(cfg.Driver))
	if driver != "" && driver != "local" {
		return false, "disallowed_volume_driver", fmt.Sprintf("aspis: volume driver %q is prohibited; only local volumes are permitted", cfg.Driver)
	}
	if len(cfg.DriverOpts) > 0 {
		return false, "disallowed_volume_opts", "aspis: custom volume DriverOpts (such as bind/device mounts) are prohibited"
	}
	return true, "", ""
}

func evaluateNetworkCreate(body []byte) (bool, string, string) {
	var cfg networkCreateRequest
	if err := json.Unmarshal(body, &cfg); err != nil {
		return false, "invalid_request_body", "aspis: could not parse network create payload"
	}
	driver := strings.ToLower(strings.TrimSpace(cfg.Driver))
	if driver != "" && driver != "bridge" && driver != "null" {
		return false, "disallowed_network_driver", fmt.Sprintf("aspis: network driver %q is prohibited", cfg.Driver)
	}
	return true, "", ""
}

func evaluateContainerCreate(p Policy, body []byte) (bool, string, string) {
	var cfg containerCreateRequest
	if err := json.Unmarshal(body, &cfg); err != nil {
		return false, "invalid_request_body", "aspis: could not parse container create payload"
	}

	hc := cfg.HostConfig
	if hc.Privileged {
		return false, "privileged_container", "aspis: privileged containers are prohibited"
	}

	rt := strings.TrimSpace(hc.Runtime)
	if rt != "" && rt != "sysbox-runc" {
		return false, "disallowed_runtime", fmt.Sprintf("aspis: runtime %q is prohibited; only sysbox-runc is permitted", rt)
	}

	for name, mode := range map[string]string{
		"pid":      hc.PidMode,
		"ipc":      hc.IpcMode,
		"uts":      hc.UTSMode,
		"network":  hc.NetworkMode,
		"userns":   hc.UsernsMode,
		"cgroupns": hc.CgroupnsMode,
	} {
		m := strings.ToLower(strings.TrimSpace(mode))
		if m == "host" || strings.HasPrefix(m, "host:") {
			return false, "host_namespace", fmt.Sprintf("aspis: host %s namespace sharing is prohibited", name)
		}
	}

	if len(hc.Devices) > 0 || len(hc.DeviceRequests) > 0 || len(hc.DeviceCgroupRules) > 0 {
		return false, "host_device", "aspis: host device passthrough is prohibited"
	}

	if len(hc.CapAdd) > 0 {
		return false, "disallowed_capability", "aspis: adding Linux capabilities (CapAdd) is prohibited"
	}

	if hc.MaskedPaths != nil || hc.ReadonlyPaths != nil {
		return false, "disallowed_path_override", "aspis: overriding MaskedPaths or ReadonlyPaths is prohibited"
	}

	for _, opt := range hc.SecurityOpt {
		low := strings.ToLower(strings.TrimSpace(opt))
		if strings.Contains(low, "unconfined") ||
			strings.Contains(low, "privileged") ||
			strings.Contains(low, "label=disable") ||
			strings.Contains(low, "label:disable") {
			return false, "disallowed_security_opt", fmt.Sprintf("aspis: security option %q is prohibited", opt)
		}
	}

	for _, bind := range hc.Binds {
		if ok, reason, msg := validateBindSpec(p, bind); !ok {
			return false, reason, msg
		}
	}

	for _, m := range hc.Mounts {
		if strings.Contains(strings.ToLower(m.Target), "docker.sock") ||
			strings.Contains(strings.ToLower(m.Source), "docker.sock") {
			return false, "docker_socket_mount", "aspis: mounting docker.sock is prohibited"
		}
		mtype := strings.ToLower(strings.TrimSpace(m.Type))
		switch mtype {
		case "tmpfs":
			continue
		case "volume":
			if ok, reason, msg := validateInlineVolumeOptions(m); !ok {
				return false, reason, msg
			}
		case "bind", "":
			if ok, reason, msg := validateBindSource(p, m.Source); !ok {
				return false, reason, msg
			}
		default:
			return false, "disallowed_mount", fmt.Sprintf("aspis: mount type %q is prohibited", m.Type)
		}
	}

	if ok, reason, msg := validateEnvList(p, cfg.Env); !ok {
		return false, reason, msg
	}

	if ok, reason, msg := validateContainerImage(p, cfg.Image); !ok {
		return false, reason, msg
	}

	return true, "", ""
}

func validateInlineVolumeOptions(m mountSpec) (bool, string, string) {
	if m.Source != "" && !validVolumeNamePattern.MatchString(m.Source) {
		return false, "disallowed_mount", "aspis: invalid named volume identifier"
	}
	if m.VolumeOptions == nil || m.VolumeOptions.DriverConfig == nil {
		return true, "", ""
	}
	dc := m.VolumeOptions.DriverConfig
	driver := strings.ToLower(strings.TrimSpace(dc.Name))
	if driver != "" && driver != "local" {
		return false, "disallowed_volume_driver", fmt.Sprintf("aspis: inline volume driver %q is prohibited", dc.Name)
	}
	if len(dc.Options) > 0 {
		return false, "disallowed_volume_opts", "aspis: inline volume driver options are prohibited"
	}
	return true, "", ""
}

func evaluateExecCreate(p Policy, body []byte) (bool, string, string) {
	var cfg execCreateRequest
	if err := json.Unmarshal(body, &cfg); err != nil {
		return false, "invalid_request_body", "aspis: could not parse exec payload"
	}
	if cfg.Privileged {
		return false, "privileged_exec", "aspis: privileged exec is prohibited"
	}
	return validateEnvList(p, cfg.Env)
}

func evaluateLegacyBuild(p Policy, query url.Values) (bool, string, string) {
	if !p.AllowLegacyBuild {
		return false, "legacy_build_denied", "aspis: legacy docker builder (DOCKER_BUILDKIT=0) is disabled by policy; use BuildKit"
	}
	if strings.TrimSpace(query.Get("remote")) != "" {
		return false, "remote_build_context_denied", "aspis: remote URL build contexts are prohibited"
	}
	if strings.EqualFold(strings.TrimSpace(query.Get("networkmode")), "host") {
		return false, "host_namespace", "aspis: host networking during docker build is prohibited"
	}
	for _, opt := range query["securityopt"] {
		low := strings.ToLower(opt)
		if strings.Contains(low, "unconfined") ||
			strings.Contains(low, "privileged") ||
			strings.Contains(low, "label=disable") ||
			strings.Contains(low, "label:disable") {
			return false, "disallowed_security_opt", "aspis: unconfined build security options are prohibited"
		}
	}
	if rawArgs := strings.TrimSpace(query.Get("buildargs")); rawArgs != "" {
		var buildArgs map[string]*string
		if err := json.Unmarshal([]byte(rawArgs), &buildArgs); err != nil {
			return false, "invalid_build_args", "aspis: could not parse buildargs payload"
		}
		keys := make([]string, 0, len(buildArgs))
		for k := range buildArgs {
			keys = append(keys, k)
		}
		if ok, _, msg := validateEnvList(p, keys); !ok {
			return false, "denied_build_arg", strings.Replace(msg, "environment variable", "build arg", 1)
		}
	}
	return true, "", ""
}

func evaluateBuildSession(p Policy, headers map[string]string) (bool, string, string) {
	for k, v := range headers {
		if !strings.EqualFold(strings.TrimSpace(k), "X-Docker-Expose-Session-Grpc-Method") {
			continue
		}
		low := strings.ToLower(v)
		if strings.Contains(low, "sshforward") {
			return false, "build_ssh_forwarding_denied", "aspis: SSH agent forwarding into docker build (--ssh) is prohibited"
		}
		if !p.AllowBuildSecrets && strings.Contains(low, "buildkit.secrets") {
			return false, "build_secrets_denied", "aspis: streaming host secrets into docker build (--secret) is prohibited by policy"
		}
	}
	return true, "", ""
}

func evaluateImageCreate(p Policy, query url.Values) (bool, string, string) {
	if strings.TrimSpace(query.Get("fromSrc")) != "" {
		return false, "image_import_denied", "aspis: docker import (fromSrc) is prohibited"
	}
	fromImage := strings.TrimSpace(query.Get("fromImage"))
	if fromImage == "" {
		return false, "missing_image_ref", "aspis: image pull requires a fromImage reference"
	}
	normalized := normalizeImageReference(fromImage)
	if !matchesRegistryPrefixes(normalized, p.AllowedPullRegistries) {
		return false, "unapproved_pull_registry", fmt.Sprintf("aspis: image pull %q is outside approved registries", fromImage)
	}
	return true, "", ""
}

func evaluateImagePush(p Policy, imageName string) (bool, string, string) {
	normalized := normalizeImageReference(imageName)
	host := extractRegistryHost(normalized)
	if publicDockerHub[host] {
		return false, "public_push_denied", "aspis: pushing images to Docker Hub is prohibited"
	}
	if len(p.AllowedPushRegistries) == 0 || !matchesRegistryPrefixes(normalized, p.AllowedPushRegistries) {
		return false, "disallowed_push_registry", fmt.Sprintf("aspis: pushing image %q is prohibited by policy", imageName)
	}
	return true, "", ""
}

func validateBindSpec(p Policy, spec string) (bool, string, string) {
	if strings.Contains(strings.ToLower(spec), "docker.sock") {
		return false, "docker_socket_mount", "aspis: mounting docker.sock is prohibited"
	}
	parts := strings.Split(spec, ":")
	if len(parts) < 2 {
		return false, "disallowed_mount", "aspis: invalid bind mount specification"
	}
	source := parts[0]
	// Plain named Docker volumes contain no path separators and match strict volume naming.
	if validVolumeNamePattern.MatchString(source) {
		return true, "", ""
	}
	return validateBindSource(p, source)
}

func checkDeniedMountSubpaths(p Policy, root, candidate string) (bool, string, string) {
	if strings.Contains(strings.ToLower(candidate), "docker.sock") {
		return false, "docker_socket_mount", "aspis: mounting docker.sock is prohibited"
	}
	rel := strings.TrimPrefix(candidate, root)
	rel = strings.TrimPrefix(rel, "/")
	lowClean := strings.ToLower(candidate)
	lowRel := strings.ToLower(rel)
	segments := strings.Split(lowClean, "/")
	for _, denied := range p.DeniedMountSubpaths {
		if denied == "" {
			continue
		}
		if strings.Contains(denied, "/") {
			if lowRel == denied || strings.HasPrefix(lowRel, denied+"/") || strings.Contains(lowClean, "/"+denied+"/") || strings.HasSuffix(lowClean, "/"+denied) {
				return false, "sensitive_mount_denied", fmt.Sprintf("aspis: mounting sensitive path %q is prohibited", denied)
			}
			continue
		}
		for _, seg := range segments {
			if seg == denied {
				return false, "sensitive_mount_denied", fmt.Sprintf("aspis: mounting sensitive path %q is prohibited", denied)
			}
		}
	}
	return true, "", ""
}

func validateBindSource(p Policy, source string) (bool, string, string) {
	if strings.Contains(source, "\x00") {
		return false, "disallowed_mount", "aspis: invalid bind mount path"
	}
	if strings.Contains(strings.ToLower(source), "docker.sock") {
		return false, "docker_socket_mount", "aspis: mounting docker.sock is prohibited"
	}
	if p.AllowedWorkspaceRoot == "" {
		return false, "workspace_unconfigured", "aspis: host bind mounts are disabled because no workspace root is configured"
	}
	if !strings.HasPrefix(source, "/") {
		return false, "disallowed_mount", "aspis: bind mount source must be an absolute path inside the approved workspace"
	}
	for _, seg := range strings.Split(source, "/") {
		if seg == ".." {
			return false, "disallowed_mount", "aspis: bind mount path traversal is prohibited"
		}
	}
	clean := path.Clean(source)
	root := p.AllowedWorkspaceRoot
	if clean != root && !strings.HasPrefix(clean, root+"/") {
		return false, "disallowed_mount", fmt.Sprintf("aspis: host mounts are restricted to %s", root)
	}

	if ok, reason, msg := checkDeniedMountSubpaths(p, root, clean); !ok {
		return false, reason, msg
	}

	// Verify on the real guest filesystem that neither the workspace root nor any
	// component of the bind mount path is a symlink escaping into the Linux guest.
	return verifyGuestPathNoSymlinkEscape(p, root, clean)
}

func verifyGuestPathNoSymlinkEscape(p Policy, root, clean string) (bool, string, string) {
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return false, "workspace_unavailable", "aspis: configured workspace root is unavailable in guest"
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return false, "symlink_mount_denied", "aspis: workspace root must be a real directory, not a symlink"
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false, "workspace_unavailable", "aspis: could not resolve workspace root"
	}
	realRoot = strings.TrimRight(filepath.Clean(realRoot), string(os.PathSeparator))

	rel := strings.TrimPrefix(clean, root)
	rel = strings.TrimPrefix(rel, "/")
	cur := root
	exists := true
	if rel != "" {
		for _, seg := range strings.Split(rel, "/") {
			cur = filepath.Join(cur, seg)
			info, lstatErr := os.Lstat(cur)
			if errors.Is(lstatErr, os.ErrNotExist) {
				exists = false
				break
			}
			if lstatErr != nil {
				return false, "disallowed_mount", "aspis: could not inspect bind mount path"
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return false, "symlink_mount_denied", "aspis: symlinks in bind mount paths are prohibited"
			}
		}
	}

	if exists {
		resolved, err := filepath.EvalSymlinks(clean)
		if err != nil {
			return false, "symlink_mount_denied", "aspis: could not safely resolve bind mount target"
		}
		resolved = filepath.Clean(resolved)
		if resolved != realRoot && !strings.HasPrefix(resolved, realRoot+string(os.PathSeparator)) {
			return false, "symlink_mount_denied", "aspis: bind mount resolves outside the approved workspace"
		}
		if ok, reason, msg := checkDeniedMountSubpaths(p, realRoot, filepath.ToSlash(resolved)); !ok {
			return false, reason, msg
		}
	}
	return true, "", ""
}

func validateEnvList(p Policy, env []string) (bool, string, string) {
	for _, entry := range env {
		key := entry
		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			key = entry[:idx]
		}
		upperKey := strings.ToUpper(strings.TrimSpace(key))
		if upperKey == "" {
			continue
		}
		for _, pattern := range p.DeniedEnvPatterns {
			if pattern == "" {
				continue
			}
			matched, err := path.Match(pattern, upperKey)
			if err == nil && matched {
				return false, "denied_env_var", fmt.Sprintf("aspis: environment variable %q is blocked by policy", upperKey)
			}
		}
	}
	return true, "", ""
}

func validateContainerImage(p Policy, rawImage string) (bool, string, string) {
	image := strings.TrimSpace(rawImage)
	if image == "" {
		return false, "missing_image_ref", "aspis: container create requires an image"
	}
	if strings.HasPrefix(strings.ToLower(image), "sha256:") {
		return true, "", ""
	}
	if !hasExplicitRegistry(image) {
		return true, "", ""
	}
	normalized := normalizeImageReference(image)
	if extractRegistryHost(normalized) == "localhost" {
		return true, "", ""
	}
	if !matchesRegistryPrefixes(normalized, p.AllowedPullRegistries) {
		return false, "unapproved_image_registry", fmt.Sprintf("aspis: image %q is outside approved registries", image)
	}
	return true, "", ""
}

func hasExplicitRegistry(ref string) bool {
	name := stripTagAndDigest(ref)
	slash := strings.IndexByte(name, '/')
	if slash <= 0 {
		return false
	}
	first := strings.ToLower(name[:slash])
	return strings.ContainsAny(first, ".:") || first == "localhost"
}

func stripTagAndDigest(ref string) string {
	s := strings.TrimSpace(ref)
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s = s[:at]
	}
	lastSlash := strings.LastIndexByte(s, '/')
	lastColon := strings.LastIndexByte(s, ':')
	if lastColon > lastSlash {
		s = s[:lastColon]
	}
	return s
}

func normalizeImageReference(ref string) string {
	name := strings.ToLower(stripTagAndDigest(ref))
	if !hasExplicitRegistry(name) {
		if !strings.Contains(name, "/") {
			return "docker.io/library/" + name
		}
		return "docker.io/" + name
	}
	slash := strings.IndexByte(name, '/')
	host := name[:slash]
	rest := name[slash+1:]
	if host == "index.docker.io" || host == "registry-1.docker.io" || host == "registry.hub.docker.com" {
		host = "docker.io"
	}
	if host == "docker.io" && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	return host + "/" + rest
}

func extractRegistryHost(normalized string) string {
	if slash := strings.IndexByte(normalized, '/'); slash >= 0 {
		return normalized[:slash]
	}
	return normalized
}

func matchesRegistryPrefixes(normalized string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix == "" {
			continue
		}
		if normalized == prefix || strings.HasPrefix(normalized, prefix+"/") {
			return true
		}
	}
	return false
}

func (e *Engine) authZHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/Plugin.Activate", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Implements":["authz"]}`))
	})
	mux.HandleFunc("/AuthZPlugin.AuthZReq", func(w http.ResponseWriter, r *http.Request) {
		var req authZRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
			e.auditor.Emit(auditEvent{
				Component: "authz",
				Event:     "docker_api",
				Decision:  "deny",
				Reason:    "invalid_authz_envelope",
			})
			writeAuthZ(w, authZResponse{Allow: false, Msg: "aspis: malformed authorization request"})
			return
		}
		allow, reason, msg := e.Evaluate(req)
		route := req.RequestURI
		if u, err := url.ParseRequestURI(req.RequestURI); err == nil {
			route = stripAPIVersion(u.Path)
		}
		if !allow || shouldAuditAllow(req.RequestMethod, route) {
			decision := "allow"
			if !allow {
				decision = "deny"
			}
			e.auditor.Emit(auditEvent{
				Component: "authz",
				Event:     "docker_api",
				Decision:  decision,
				Reason:    reason,
				Method:    strings.ToUpper(req.RequestMethod),
				Path:      route,
			})
		}
		writeAuthZ(w, authZResponse{Allow: allow, Msg: msg})
	})
	mux.HandleFunc("/AuthZPlugin.AuthZRes", func(w http.ResponseWriter, r *http.Request) {
		var req authZRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err == nil {
			e.HandleResponse(req)
		}
		writeAuthZ(w, authZResponse{Allow: true})
	})
	return mux
}

func shouldAuditAllow(method, route string) bool {
	if !strings.EqualFold(method, http.MethodPost) {
		return false
	}
	return route == "/containers/create" ||
		containerStartPattern.MatchString(route) ||
		route == "/images/create" ||
		route == "/images/load" ||
		route == "/volumes/create" ||
		route == "/networks/create" ||
		route == "/build" ||
		route == "/session" ||
		imagePushPattern.MatchString(route)
}

func writeAuthZ(w http.ResponseWriter, resp authZResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// daemonProxyHandler provides a minimal HTTP CONNECT proxy bound to loopback inside the VM
// for dockerd/buildkitd ONLY (so BuildKit FROM pulls obey the private registry host allowlist
// without interfering with container networking).
func (e *Engine) daemonProxyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			e.auditor.Emit(auditEvent{
				Component: "daemon-proxy",
				Event:     "proxy_request",
				Decision:  "deny",
				Reason:    "method_not_allowed",
				Method:    r.Method,
			})
			http.Error(w, "aspis: only HTTPS CONNECT is permitted", http.StatusMethodNotAllowed)
			return
		}

		host, port, err := net.SplitHostPort(r.Host)
		host = strings.ToLower(strings.TrimSpace(host))
		if err != nil || port != "443" || host == "" || net.ParseIP(host) != nil {
			e.auditor.Emit(auditEvent{
				Component: "daemon-proxy",
				Event:     "proxy_connect",
				Decision:  "deny",
				Reason:    "invalid_connect_target",
				Target:    r.Host,
			})
			http.Error(w, "aspis: invalid proxy destination", http.StatusForbidden)
			return
		}

		if !e.isAllowedProxyHost(host) {
			e.auditor.Emit(auditEvent{
				Component: "daemon-proxy",
				Event:     "proxy_connect",
				Decision:  "deny",
				Reason:    "unapproved_proxy_host",
				Target:    host,
			})
			http.Error(w, "aspis: registry host not in DaemonProxyHosts", http.StatusForbidden)
			return
		}

		resolveCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		ips, err := e.resolveIPs(resolveCtx, host)
		cancel()
		if err != nil || len(ips) == 0 {
			e.auditor.Emit(auditEvent{
				Component: "daemon-proxy",
				Event:     "proxy_connect",
				Decision:  "error",
				Reason:    "upstream_dns_failed",
				Target:    host,
			})
			http.Error(w, "aspis: upstream DNS resolution failed", http.StatusBadGateway)
			return
		}

		// Reject if any resolved address targets loopback, link-local, multicast, or the VM host gateway.
		var targetIP net.IP
		for _, ip := range ips {
			if isDisallowedProxyIP(ip, e.hostGateway) {
				e.auditor.Emit(auditEvent{
					Component: "daemon-proxy",
					Event:     "proxy_connect",
					Decision:  "deny",
					Reason:    "disallowed_proxy_ip",
					Target:    host,
				})
				http.Error(w, "aspis: resolved proxy IP is prohibited", http.StatusForbidden)
				return
			}
			if targetIP == nil {
				targetIP = ip
			}
		}

		upstream, err := net.DialTimeout("tcp", net.JoinHostPort(targetIP.String(), port), 15*time.Second)
		if err != nil {
			e.auditor.Emit(auditEvent{
				Component: "daemon-proxy",
				Event:     "proxy_connect",
				Decision:  "error",
				Reason:    "upstream_dial_failed",
				Target:    host,
			})
			http.Error(w, "aspis: upstream connection failed", http.StatusBadGateway)
			return
		}

		hijacker, ok := w.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(w, "aspis: hijacking unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, _, err := hijacker.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}

		e.auditor.Emit(auditEvent{
			Component: "daemon-proxy",
			Event:     "proxy_connect",
			Decision:  "allow",
			Target:    host,
		})

		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

		var wg sync.WaitGroup
		wg.Add(2)
		pipe := func(dst io.WriteCloser, src io.Reader) {
			defer wg.Done()
			_, _ = io.Copy(dst, src)
			if tc, ok := dst.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}
		go pipe(upstream, clientConn)
		go pipe(clientConn, upstream)
		wg.Wait()
		_ = clientConn.Close()
		_ = upstream.Close()
	})
}

func (e *Engine) isAllowedProxyHost(host string) bool {
	p := e.Policy()
	for _, allowed := range p.DaemonProxyHosts {
		if host == allowed {
			return true
		}
	}
	return false
}

func main() {
	policyPath := flag.String("policy", defaultPolicyPath, "Path to normalized Aspis policy JSON")
	socketPath := flag.String("socket", defaultPluginSock, "Unix socket path for Docker AuthZ plugin")
	proxyAddr := flag.String("proxy-addr", defaultProxyAddr, "Loopback listen address for daemon-only CONNECT proxy")
	statePath := flag.String("state", defaultStatePath, "Path to persisted sanitized container store")
	flag.Parse()

	auditor := NewAuditor(os.Stdout)
	policy, err := loadPolicy(*policyPath)
	if err != nil {
		auditor.Emit(auditEvent{
			Component: "authz",
			Event:     "startup",
			Decision:  "error",
			Reason:    "invalid_policy",
		})
		fmt.Fprintf(os.Stderr, "aspis-authz: failed to load policy %s: %v\n", *policyPath, err)
		os.Exit(1)
	}

	engine := NewEngineWithState(policy, auditor, *statePath)

	if err := os.MkdirAll(path.Dir(*socketPath), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "aspis-authz: mkdir failed: %v\n", err)
		os.Exit(1)
	}
	_ = os.Remove(*socketPath)

	unixListener, err := net.Listen("unix", *socketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aspis-authz: listen %s failed: %v\n", *socketPath, err)
		os.Exit(1)
	}
	if err := os.Chmod(*socketPath, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "aspis-authz: chmod %s failed: %v\n", *socketPath, err)
		os.Exit(1)
	}

	authzServer := &http.Server{
		Handler:           engine.authZHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var proxyServer *http.Server
	if len(policy.DaemonProxyHosts) > 0 && *proxyAddr != "" {
		proxyListener, err := net.Listen("tcp", *proxyAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "aspis-authz: proxy listen %s failed: %v\n", *proxyAddr, err)
			os.Exit(1)
		}
		proxyServer = &http.Server{
			Handler:           engine.daemonProxyHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if err := proxyServer.Serve(proxyListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintf(os.Stderr, "aspis-authz: proxy error: %v\n", err)
			}
		}()
	}

	auditor.Emit(auditEvent{
		Component: "authz",
		Event:     "startup",
		Decision:  "info",
		Reason:    "ready",
	})

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range sigCh {
			if sig == syscall.SIGHUP {
				if updated, err := loadPolicy(*policyPath); err == nil {
					engine.UpdatePolicy(updated)
					auditor.Emit(auditEvent{
						Component: "authz",
						Event:     "policy_reload",
						Decision:  "info",
						Reason:    "reloaded",
					})
				} else {
					auditor.Emit(auditEvent{
						Component: "authz",
						Event:     "policy_reload",
						Decision:  "error",
						Reason:    "reload_failed",
					})
				}
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = authzServer.Shutdown(ctx)
			if proxyServer != nil {
				_ = proxyServer.Shutdown(ctx)
			}
			cancel()
			_ = os.Remove(*socketPath)
			return
		}
	}()

	if err := authzServer.Serve(unixListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "aspis-authz: serve error: %v\n", err)
		os.Exit(1)
	}
}
