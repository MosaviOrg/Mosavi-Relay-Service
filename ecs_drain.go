package main

// Drain websockets when the ALB starts deregistering this task
// (NOSTR_RELAY_DRAIN_ON_ECS_STOP).
//
// On ECS a stopping task is first deregistered from its target group; the
// target then stays "draining" for the whole deregistration delay, and the
// ALB cuts the remaining websockets when that delay ends. SIGTERM only comes
// after it, so a SIGTERM-triggered drain (NOSTR_RELAY_GRACEFUL_SHUTDOWN)
// always comes too late. The task metadata DesiredStatus is no signal either:
// as measured, it stays RUNNING for the whole delay, up to SIGTERM.
//
// This poller therefore asks ELB (DescribeTargetHealth, credentials from the
// default chain = ECS task role) for the health state of this task's own
// target (private IPv4 from task metadata v4, port = listen port):
//
//   off      no goroutine, no SDK client, no request (default; unchanged behaviour)
//   observe  logs NOSTR_TARGET_HEALTH on every state change plus a heartbeat
//            every 5 minutes; never drains
//   on       as observe, and the first state=draining starts
//            relayer.Server.DrainWebsockets once (the listener stays open)
//
// Without NOSTR_RELAY_DRAIN_TARGET_GROUP_ARN, or when the task IP cannot be
// read from task metadata at startup, the poller does not start. A failed
// request, a timeout, AccessDenied or a target missing from the result never
// triggers anything; only a bounded number of warnings is logged.
//
// NOSTR_RELAY_DRAIN_WINDOW_SEC (default 60) must stay below the target group
// deregistration delay, otherwise the ALB cuts the
// connections before the batched drain has finished.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/MosaviOrg/Mosavi-Relay-Service/relayer/v2"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/smithy-go"
)

type ecsDrainMode string

const (
	ecsDrainOff     ecsDrainMode = "off"
	ecsDrainObserve ecsDrainMode = "observe"
	ecsDrainOn      ecsDrainMode = "on"

	ecsMetadataEnv     = "ECS_CONTAINER_METADATA_URI_V4"
	drainTargetARNEnv  = "NOSTR_RELAY_DRAIN_TARGET_GROUP_ARN"
	drainTargetPortEnv = "NOSTR_RELAY_DRAIN_TARGET_PORT"

	// ELB API calls count against an account-wide request rate, so poll
	// gently: 5s by default, never faster than 1s.
	defaultECSDrainPoll = 5000 * time.Millisecond
	minECSDrainPoll     = 1000 * time.Millisecond
	// Must stay below the target group deregistration delay.
	defaultECSDrainWindow  = 60 * time.Second
	ecsMetadataTimeout     = time.Second
	targetHealthTimeout    = 2 * time.Second
	targetHealthHeartbeat  = 5 * time.Minute
	ecsPollWarnLimit       = 5
	ecsMetadataMaxBodySize = 1 << 20

	targetStateDraining = "draining"
)

// targetHealthAPI is the part of the ELBv2 client the poller uses.
type targetHealthAPI interface {
	DescribeTargetHealth(ctx context.Context, in *elbv2.DescribeTargetHealthInput, optFns ...func(*elbv2.Options)) (*elbv2.DescribeTargetHealthOutput, error)
}

type ecsDrainConfig struct {
	mode           ecsDrainMode
	poll           time.Duration
	drain          relayer.GracefulShutdownConfig
	metadataURI    string
	targetGroupARN string
	// targetPort overrides the target port; 0 = the relay listen port.
	targetPort int
	// newClient builds the ELB client; nil = AWS SDK default config. Tests
	// inject a fake here.
	newClient func(ctx context.Context, region string) (targetHealthAPI, error)
}

func (c ecsDrainConfig) enabled() bool { return c.mode == ecsDrainObserve || c.mode == ecsDrainOn }

func loadECSDrainConfig() ecsDrainConfig {
	c := ecsDrainConfig{
		mode: ecsDrainOff,
		poll: time.Duration(envPositiveInt("NOSTR_RELAY_DRAIN_POLL_MS", int(defaultECSDrainPoll/time.Millisecond), false)) * time.Millisecond,
		drain: relayer.GracefulShutdownConfig{
			Window:  time.Duration(envPositiveInt("NOSTR_RELAY_DRAIN_WINDOW_SEC", int(defaultECSDrainWindow/time.Second), false)) * time.Second,
			Batches: envPositiveInt("NOSTR_RELAY_GRACEFUL_SHUTDOWN_BATCHES", relayer.DefaultGracefulBatches, false),
		},
		metadataURI:    strings.TrimSpace(os.Getenv(ecsMetadataEnv)),
		targetGroupARN: strings.TrimSpace(os.Getenv(drainTargetARNEnv)),
		targetPort:     envPositiveInt(drainTargetPortEnv, 0, true),
	}
	if c.poll < minECSDrainPoll {
		slog.Warn("env value below minimum, using minimum", "name", "NOSTR_RELAY_DRAIN_POLL_MS", "value", c.poll.Milliseconds(), "minimum", minECSDrainPoll.Milliseconds())
		c.poll = minECSDrainPoll
	}
	if c.targetPort > 65535 {
		slog.Warn("invalid env value, using default", "name", drainTargetPortEnv, "value", c.targetPort, "default", 0)
		c.targetPort = 0
	}
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("NOSTR_RELAY_DRAIN_ON_ECS_STOP"))); v {
	case "", "off":
	case "observe":
		c.mode = ecsDrainObserve
	case "on":
		c.mode = ecsDrainOn
	default:
		slog.Warn("invalid env value, using default", "name", "NOSTR_RELAY_DRAIN_ON_ECS_STOP", "value", v, "default", "off")
	}
	return c
}

// regionFromARN returns the region field of an ARN
// (arn:partition:service:region:account:resource), or "".
func regionFromARN(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" {
		return ""
	}
	return parts[3]
}

func defaultTargetHealthClient(ctx context.Context, region string) (targetHealthAPI, error) {
	var opts []func(*config.LoadOptions) error
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return elbv2.NewFromConfig(cfg), nil
}

type ecsTaskNetworks struct {
	Containers []struct {
		Networks []struct {
			IPv4Addresses []string `json:"IPv4Addresses"`
		} `json:"Networks"`
	} `json:"Containers"`
}

// fetchTaskIPv4 reads the task's private IPv4 from ${ECS_CONTAINER_METADATA_URI_V4}/task
// (first non-empty Containers[].Networks[].IPv4Addresses[0]; with awsvpc all
// containers of a task share it).
func fetchTaskIPv4(ctx context.Context, client *http.Client, metadataURI string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(metadataURI, "/")+"/task", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, ecsMetadataMaxBodySize))
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	var task ecsTaskNetworks
	if err := json.NewDecoder(io.LimitReader(resp.Body, ecsMetadataMaxBodySize)).Decode(&task); err != nil {
		return "", fmt.Errorf("decode: %w", err)
	}
	for _, c := range task.Containers {
		for _, n := range c.Networks {
			if len(n.IPv4Addresses) > 0 && strings.TrimSpace(n.IPv4Addresses[0]) != "" {
				return strings.TrimSpace(n.IPv4Addresses[0]), nil
			}
		}
	}
	return "", errors.New("no IPv4 address in task metadata")
}

type targetHealth struct {
	State  string
	Reason string
}

type targetHealthPoller struct {
	cfg        ecsDrainConfig
	listenPort int
	drain      func(context.Context, relayer.GracefulShutdownConfig) relayer.GracefulShutdownResult
	httpClient *http.Client
	heartbeat  time.Duration
	reqTimeout time.Duration
	// info / warn write one line: a stable message and key/value fields
	info func(msg string, args ...any)
	warn func(msg string, args ...any)

	api       targetHealthAPI
	targetID  string
	port      int32
	start     time.Time
	last      targetHealth
	seen      bool
	lastLog   time.Time
	triggered bool
	warnings  int
}

func newTargetHealthPoller(cfg ecsDrainConfig, listenPort int, drain func(context.Context, relayer.GracefulShutdownConfig) relayer.GracefulShutdownResult) *targetHealthPoller {
	return &targetHealthPoller{
		cfg:        cfg,
		listenPort: listenPort,
		drain:      drain,
		httpClient: &http.Client{Timeout: ecsMetadataTimeout},
		heartbeat:  targetHealthHeartbeat,
		reqTimeout: targetHealthTimeout,
		info:       func(m string, args ...any) { slog.Info(m, args...) },
		warn:       func(m string, args ...any) { slog.Warn(m, args...) },
	}
}

// setup resolves the target (IP + port) and builds the ELB client. It
// returns false (with one log line) when the poller cannot run.
func (p *targetHealthPoller) setup(ctx context.Context) bool {
	if p.cfg.targetGroupARN == "" {
		p.info(targetHealthMsg+" poller not started", "reason", drainTargetARNEnv+" is not set", "mode", p.cfg.mode)
		return false
	}
	if p.cfg.metadataURI == "" {
		p.warn(targetHealthMsg+" poller not started", "reason", ecsMetadataEnv+" is not set (task IP unknown)", "mode", p.cfg.mode)
		return false
	}
	ip, err := fetchTaskIPv4(ctx, p.httpClient, p.cfg.metadataURI)
	if err != nil {
		p.warn(targetHealthMsg+" poller not started", "reason", "task IPv4 from metadata failed", "error", errText(err), "mode", p.cfg.mode)
		return false
	}
	port := p.cfg.targetPort
	if port == 0 {
		port = p.listenPort
	}
	newClient := p.cfg.newClient
	if newClient == nil {
		newClient = defaultTargetHealthClient
	}
	api, err := newClient(ctx, regionFromARN(p.cfg.targetGroupARN))
	if err != nil {
		p.warn(targetHealthMsg+" poller not started", "reason", "AWS config failed", "error", errText(err), "mode", p.cfg.mode)
		return false
	}
	p.api, p.targetID, p.port = api, ip, int32(port)
	return true
}

// run polls until ctx is done.
func (p *targetHealthPoller) run(ctx context.Context) {
	p.start = time.Now()
	if !p.setup(ctx) {
		return
	}
	// the target id is the task's IP address: not logged, only its port
	p.info(targetHealthMsg+" poller started", "mode", p.cfg.mode, "target_port", p.port,
		"target_group", p.cfg.targetGroupARN, "poll", p.cfg.poll.String(), "drain_window", p.cfg.drain.Window.String())
	tick := time.NewTicker(p.cfg.poll)
	defer tick.Stop()
	for {
		p.pollOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (p *targetHealthPoller) pollOnce(ctx context.Context) {
	th, err := p.fetch(ctx)
	if err != nil {
		if ctx.Err() == nil {
			p.pollWarn(describePollError(err))
		}
		return
	}
	// a successful poll ends a run of failures: the next failure is reported again
	p.warnings = 0
	now := time.Now()
	changed := !p.seen || th != p.last
	if changed || now.Sub(p.lastLog) >= p.heartbeat {
		kind := "change"
		if !changed {
			kind = "heartbeat"
		}
		p.info(targetHealthMsg, "state", th.State, "since_start_ms", now.Sub(p.start).Milliseconds(),
			"mode", p.cfg.mode, "event", kind, "reason", th.Reason)
		p.lastLog = now
	}
	p.seen, p.last = true, th

	if p.cfg.mode == ecsDrainOn && !p.triggered && th.State == targetStateDraining {
		p.triggered = true
		p.info(targetHealthMsg+" drain triggered", "state", th.State, "since_start_ms", now.Sub(p.start).Milliseconds(),
			"window", p.cfg.drain.Window.String())
		// Keep polling (and logging) while the drain runs.
		go p.drain(context.Background(), p.cfg.drain)
	}
}

var errTargetMissing = errors.New("target not in DescribeTargetHealth result")

func (p *targetHealthPoller) fetch(ctx context.Context) (targetHealth, error) {
	rctx, cancel := context.WithTimeout(ctx, p.reqTimeout)
	defer cancel()
	out, err := p.api.DescribeTargetHealth(rctx, &elbv2.DescribeTargetHealthInput{
		TargetGroupArn: aws.String(p.cfg.targetGroupARN),
		Targets:        []elbv2types.TargetDescription{{Id: aws.String(p.targetID), Port: aws.Int32(p.port)}},
	})
	if err != nil {
		return targetHealth{}, err
	}
	for _, d := range out.TargetHealthDescriptions {
		if d.Target == nil || aws.ToString(d.Target.Id) != p.targetID {
			continue
		}
		if d.Target.Port != nil && *d.Target.Port != p.port {
			continue
		}
		if d.TargetHealth == nil || d.TargetHealth.State == "" {
			return targetHealth{}, errors.New("target health state missing")
		}
		return targetHealth{State: string(d.TargetHealth.State), Reason: string(d.TargetHealth.Reason)}, nil
	}
	return targetHealth{}, fmt.Errorf("%w (id=%s port=%d)", errTargetMissing, p.targetID, p.port)
}

func isAccessDenied(err error) bool {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		switch ae.ErrorCode() {
		case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation":
			return true
		}
	}
	return false
}

func describePollError(err error) string {
	if isAccessDenied(err) {
		return fmt.Sprintf("access denied: task role needs elasticloadbalancing:DescribeTargetHealth (Resource \"*\"): %s", errText(err))
	}
	return errText(err)
}

// targetHealthMsg is the message (prefix) of the target health poller lines.
const targetHealthMsg = "NOSTR_TARGET_HEALTH"

// pollWarn logs at most ecsPollWarnLimit warnings per run of failed polls,
// then one final notice; a successful poll starts a new run.
func (p *targetHealthPoller) pollWarn(errText string) {
	p.warnings++
	switch {
	case p.warnings <= ecsPollWarnLimit:
		p.warn(targetHealthMsg+" poll failed", "error", errText, "mode", p.cfg.mode)
	case p.warnings == ecsPollWarnLimit+1:
		p.warn(targetHealthMsg+" further poll warnings suppressed until a poll succeeds", "mode", p.cfg.mode)
	}
}
