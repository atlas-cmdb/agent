// Package runner is the agent's main loop: claim jobs (long poll, doubles as the heartbeat),
// run them under the local policy with a concurrency limit, stream results in chunks (which
// renews the lease), and stop jobs Atlas cancels.
package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/atlas-cmdb/agent/internal/actions"
	"github.com/atlas-cmdb/agent/internal/client"
	"github.com/atlas-cmdb/agent/internal/config"
	"github.com/atlas-cmdb/agent/internal/seal"
)

const (
	flushInterval   = 2 * time.Second
	leaseRenewal    = 20 * time.Second
	flushResults    = 500
	flushBytes      = 512 << 10
	maxBackoff      = time.Minute
	claimWait       = 25
	defaultTimeout  = 5 * time.Minute
	completeTimeout = 30 * time.Second
)

type Runner struct {
	Client   *client.Client
	Config   *config.Config
	Identity *client.Identity
	Version  string
	Logger   *slog.Logger

	mu      sync.Mutex
	running map[string]context.CancelFunc
}

func (r *Runner) report(free int) client.Report {
	supported := actions.Supported()
	offered := map[string]int{}
	for name, version := range supported {
		if r.Config.Policy.AllowsAction(name) {
			offered[name] = version
		}
	}
	return client.Report{
		Version: r.Version,
		Actions: offered,
		Policy:  r.Config.Policy.Report(supported, r.Config.CredentialNames()),
		Max:     free,
		Wait:    claimWait,
	}
}

func jitter(d time.Duration) time.Duration {
	return d/2 + time.Duration(rand.Int64N(int64(d)))
}

func sleep(ctx context.Context, d time.Duration, wake <-chan struct{}) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	case <-wake:
	}
}

// Run until the context ends. Permanent errors (revoked agent) end it with an error.
func (r *Runner) Run(ctx context.Context) error {
	if r.Logger == nil {
		r.Logger = slog.Default()
	}
	r.running = map[string]context.CancelFunc{}
	nudge := make(chan struct{}, 1)
	go r.events(ctx, nudge)

	slots := make(chan struct{}, r.Config.Policy.MaxConcurrency)
	freed := make(chan struct{}, r.Config.Policy.MaxConcurrency)
	var wg sync.WaitGroup
	defer wg.Wait()
	backoff := time.Second
	for ctx.Err() == nil {
		free := cap(slots) - len(slots)
		if free == 0 {
			select {
			case <-ctx.Done():
			case <-freed:
			}
			continue
		}
		jobs, err := r.Client.Claim(ctx, r.report(free))
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			var apiErr *client.Error
			if errors.As(err, &apiErr) && apiErr.Permanent() {
				return fmt.Errorf("Atlas refused this agent (%w): it may have been revoked", err)
			}
			r.Logger.Warn("claim failed", "error", err, "retry_in", backoff)
			sleep(ctx, jitter(backoff), nudge)
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		backoff = time.Second
		for _, job := range jobs {
			slots <- struct{}{}
			wg.Add(1)
			go func(job client.Job) {
				defer wg.Done()
				defer func() {
					<-slots
					select {
					case freed <- struct{}{}:
					default:
					}
				}()
				r.execute(ctx, job)
			}(job)
		}
	}
	return nil
}

// events keeps the SSE stream open: cancel notifications stop running jobs at once.
func (r *Runner) events(ctx context.Context, nudge chan<- struct{}) {
	backoff := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := r.Client.Events(ctx, func(event client.Event) {
			switch event.Type {
			case "cancel":
				r.mu.Lock()
				if cancel := r.running[event.JobID]; cancel != nil {
					cancel()
				}
				r.mu.Unlock()
			case "job":
				select {
				case nudge <- struct{}{}:
				default:
				}
			}
		})
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		r.Logger.Debug("event stream ended", "error", err)
		sleep(ctx, jitter(backoff), nil)
		backoff = min(backoff*2, maxBackoff)
	}
}

func (r *Runner) credential(job client.Job) (string, map[string]any, error) {
	if job.Credential == nil {
		return "", nil, nil
	}
	if job.Credential.Local != "" {
		kind, value, ok := r.Config.Credential(job.Credential.Local)
		if !ok {
			return "", nil, fmt.Errorf("no local credential %q", job.Credential.Local)
		}
		return kind, value, nil
	}
	plain, err := seal.Open(job.Credential.Sealed, r.Identity.Encryption)
	if err != nil {
		return "", nil, errors.New("the credential could not be opened with this agent's key (enter its value again in Atlas)")
	}
	var value map[string]any
	if err := json.Unmarshal(plain, &value); err != nil {
		return "", nil, errors.New("the credential is not valid JSON")
	}
	return job.Credential.Kind, value, nil
}

// stream batches results and log lines into chunks and keeps the lease alive. A chunk holds at
// most flushResults results and about flushBytes of them, well inside Atlas' 1 MB chunk limit.
type stream struct {
	mu       sync.Mutex
	results  []any
	sizes    []int
	log      []string
	bytes    int
	seq      int
	sending  sync.Mutex
	cancel   context.CancelFunc
	runner   *Runner
	jobID    string
	flushNow chan struct{}
}

func (s *stream) emit(result any) {
	data, _ := json.Marshal(result)
	s.mu.Lock()
	s.results = append(s.results, result)
	s.sizes = append(s.sizes, len(data))
	s.bytes += len(data)
	full := len(s.results) >= flushResults || s.bytes >= flushBytes
	s.mu.Unlock()
	if full {
		select {
		case s.flushNow <- struct{}{}:
		default:
		}
	}
}

func (s *stream) logf(format string, args ...any) {
	s.mu.Lock()
	s.log = append(s.log, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

// flush sends everything buffered so far, split into chunks of bounded size, in order.
func (s *stream) flush(ctx context.Context) error {
	s.sending.Lock()
	defer s.sending.Unlock()
	s.mu.Lock()
	results, sizes, log := s.results, s.sizes, s.log
	s.results, s.sizes, s.log, s.bytes = nil, nil, nil, 0
	s.mu.Unlock()
	for first := true; first || len(results) > 0; first = false {
		n, size := 0, 0
		for n < len(results) && n < flushResults && (n == 0 || size+sizes[n] <= flushBytes) {
			size += sizes[n]
			n++
		}
		chunk := client.Chunk{Seq: s.seq, Results: results[:n]}
		if first {
			chunk.Log = log
		}
		results, sizes = results[n:], sizes[n:]
		s.seq++
		if err := s.send(ctx, chunk); err != nil {
			return err
		}
	}
	return nil
}

func (s *stream) send(ctx context.Context, chunk client.Chunk) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		var cancel bool
		if cancel, err = s.runner.Client.SendChunk(ctx, s.jobID, chunk); err == nil {
			if cancel {
				s.cancel()
			}
			return nil
		}
		var apiErr *client.Error
		if errors.As(err, &apiErr) && apiErr.Status < 500 && apiErr.Status != 429 {
			s.cancel() // job gone or over its limits: stop working on it
			return err
		}
		time.Sleep(time.Duration(attempt+1) * time.Second)
	}
	return err
}

func (r *Runner) execute(parent context.Context, job client.Job) {
	logger := r.Logger.With("job", job.ID, "action", job.Action)
	timeout := time.Duration(job.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	r.mu.Lock()
	r.running[job.ID] = cancel
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.running, job.ID)
		r.mu.Unlock()
	}()

	out := &stream{cancel: cancel, runner: r, jobID: job.ID, flushNow: make(chan struct{}, 1)}
	finish := func(status string, summary map[string]any, failure error) {
		completeCtx, done := context.WithTimeout(context.WithoutCancel(parent), completeTimeout)
		defer done()
		if err := out.flush(completeCtx); err != nil {
			logger.Warn("final chunk failed", "error", err)
		}
		message := ""
		if failure != nil {
			message = failure.Error()
		}
		if err := r.Client.Complete(completeCtx, job.ID, status, summary, message); err != nil {
			logger.Warn("complete failed", "error", err)
		}
		logger.Info("job finished", "status", status)
	}

	action, ok := actions.Get(job.Action)
	switch {
	case !ok || action.Version < job.Version:
		finish("failed", nil, fmt.Errorf("this agent does not support %s v%d", job.Action, job.Version))
		return
	case !r.Config.Policy.AllowsAction(job.Action):
		finish("failed", nil, fmt.Errorf("%s is not allowed by the agent's policy", job.Action))
		return
	}
	kind, credential, err := r.credential(job)
	if err != nil {
		finish("failed", nil, err)
		return
	}
	logger.Info("job started")

	// periodic flushes renew the lease even when an action is quiet
	stopFlusher := make(chan struct{})
	flusherDone := make(chan struct{})
	go func() {
		defer close(flusherDone)
		ticker := time.NewTicker(flushInterval)
		defer ticker.Stop()
		lastSent := time.Now()
		for {
			select {
			case <-stopFlusher:
				return
			case <-out.flushNow:
			case <-ticker.C:
				out.mu.Lock()
				idle := len(out.results) == 0 && len(out.log) == 0
				out.mu.Unlock()
				if idle && time.Since(lastSent) < leaseRenewal {
					continue
				}
			}
			if err := out.flush(ctx); err != nil && ctx.Err() == nil {
				logger.Warn("chunk failed", "error", err)
			}
			lastSent = time.Now()
		}
	}()

	summary, runErr := action.Run(ctx, job.Params, &actions.Env{
		Policy:         &r.Config.Policy,
		Credential:     credential,
		CredentialKind: kind,
		Emit:           out.emit,
		Log:            out.logf,
	})
	close(stopFlusher)
	<-flusherDone

	switch {
	case runErr == nil && ctx.Err() == nil:
		finish("succeeded", summary, nil)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		finish("failed", summary, fmt.Errorf("timed out after %s", timeout))
	case ctx.Err() != nil:
		finish("failed", summary, errors.New("cancelled"))
	default:
		finish("failed", summary, runErr)
	}
}
