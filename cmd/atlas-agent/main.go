// atlas-agent runs typed network actions for Atlas CMDB inside a customer network, under a
// policy the customer controls. It only opens outbound HTTPS connections to Atlas.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/atlas-cmdb/agent/internal/actions"
	"github.com/atlas-cmdb/agent/internal/client"
	"github.com/atlas-cmdb/agent/internal/config"
	"github.com/atlas-cmdb/agent/internal/runner"
)

// Version is set at build time (-ldflags "-X main.Version=v1.2.3").
var Version = "dev"

const usage = `atlas-agent ` + "%s" + `

  atlas-agent register --url https://atlas.example --token atlasr_… [--tags a,b] [--name NAME]
  atlas-agent run [--config FILE]
  atlas-agent policy check [--config FILE]
  atlas-agent version

Common flags: --state DIR (default %s), --allow-http (local development only).
`

func defaultState() string {
	if value := os.Getenv("ATLAS_AGENT_STATE"); value != "" {
		return value
	}
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\atlas-agent`
	}
	return "/var/lib/atlas-agent"
}

func defaultConfig() string {
	if value := os.Getenv("ATLAS_AGENT_CONFIG"); value != "" {
		return value
	}
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\atlas-agent\atlas-agent.toml`
	}
	return "/etc/atlas-agent/atlas-agent.toml"
}

func main() {
	if len(os.Args) < 2 {
		fmt.Printf(usage, Version, defaultState())
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "register":
		err = register(os.Args[2:])
	case "run":
		err = run(os.Args[2:])
	case "policy":
		err = policyCheck(os.Args[2:])
	case "version":
		fmt.Println(Version)
	default:
		fmt.Printf(usage, Version, defaultState())
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "atlas-agent:", err)
		os.Exit(1)
	}
}

func register(args []string) error {
	flags := flag.NewFlagSet("register", flag.ExitOnError)
	url := flags.String("url", "", "Atlas URL")
	token := flags.String("token", os.Getenv("ATLAS_AGENT_TOKEN"), "one-time registration token")
	tags := flags.String("tags", "", "comma-separated tags")
	hostname, _ := os.Hostname()
	name := flags.String("name", hostname, "agent name shown in Atlas")
	state := flags.String("state", defaultState(), "state directory")
	allowHTTP := flags.Bool("allow-http", false, "allow an http:// Atlas URL (development only)")
	ifUnregistered := flags.Bool("if-unregistered", false, "do nothing when the state already holds an agent (container init steps)")
	_ = flags.Parse(args)
	if *ifUnregistered {
		if existing, err := client.LoadIdentity(*state); err == nil {
			fmt.Printf("already registered as %s (%s)\n", existing.Name, existing.AgentID)
			return nil
		}
	}
	if *url == "" || *token == "" {
		return fmt.Errorf("--url and --token are required")
	}
	base, err := client.ParseURL(*url, *allowHTTP)
	if err != nil {
		return err
	}
	if _, err := client.LoadIdentity(*state); err == nil {
		return fmt.Errorf("%s already holds a registered agent", *state)
	}
	signing, encryption, err := client.NewKeys()
	if err != nil {
		return err
	}
	id := &client.Identity{Signing: signing, Encryption: encryption}
	var tagList []string
	for _, tag := range strings.Split(*tags, ",") {
		if tag = strings.TrimSpace(tag); tag != "" {
			tagList = append(tagList, tag)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := client.Register(ctx, base, *token, *name, tagList, id, Version, runtime.GOOS+"/"+runtime.GOARCH); err != nil {
		return err
	}
	if err := id.Save(*state); err != nil {
		return err
	}
	fmt.Printf("registered %s (%s) with %s\nstate: %s\nnext: define a policy in %s, then run `atlas-agent run`\n",
		id.Name, id.AgentID, id.URL, *state, defaultConfig())
	return nil
}

func run(args []string) error {
	flags := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := flags.String("config", defaultConfig(), "policy and local credentials")
	state := flags.String("state", defaultState(), "state directory")
	allowHTTP := flags.Bool("allow-http", false, "allow an http:// Atlas URL (development only)")
	debug := flags.Bool("debug", false, "verbose logging")
	_ = flags.Parse(args)

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	id, err := client.LoadIdentity(*state)
	if err != nil {
		return err
	}
	api, err := client.New(id, *allowHTTP)
	if err != nil {
		return err
	}
	if len(cfg.Policy.Actions) == 0 {
		logger.Warn("the policy allows no actions: this agent will not run jobs", "config", *configPath)
	}
	logger.Info("atlas-agent started", "version", Version, "agent", id.AgentID, "atlas", id.URL,
		"actions", cfg.Policy.Actions, "allow", cfg.Policy.AllowCIDRs)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return (&runner.Runner{Client: api, Config: cfg, Identity: id, Version: Version, Logger: logger}).Run(ctx)
}

func policyCheck(args []string) error {
	if len(args) == 0 || args[0] != "check" {
		return fmt.Errorf("usage: atlas-agent policy check [--config FILE]")
	}
	flags := flag.NewFlagSet("policy check", flag.ExitOnError)
	configPath := flags.String("config", defaultConfig(), "policy and local credentials")
	_ = flags.Parse(args[1:])
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(map[string]any{
		"config":    *configPath,
		"supported": actions.Names(),
		"effective": cfg.Policy.Report(actions.Supported(), cfg.CredentialNames()),
	}, "", "  ")
	fmt.Println(string(out))
	return nil
}
