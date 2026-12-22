// Package check is the dry-run validation command (`envoy-control-plane
// check`): it loads the same settings and inputs as the running control
// plane (static routes, SSO profiles, docker-compose service labels and/or
// the live docker daemon's containers), runs them through the same
// discovery and snapshot build, and reports every accepted and rejected
// router, without starting any server.
package check

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/docker/docker/api/types/container"
	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"

	"github.com/bryanpfremm/envoy-control-plane/internal/compose"
	"github.com/bryanpfremm/envoy-control-plane/internal/config"
	"github.com/bryanpfremm/envoy-control-plane/internal/dockerwatch"
	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/pipeline"
	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
	"github.com/bryanpfremm/envoy-control-plane/internal/sso"
	"github.com/bryanpfremm/envoy-control-plane/internal/staticconfig"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// Exit codes.
const (
	// ExitOK: the configuration built, nothing was rejected (and Envoy
	// accepted it, when asked).
	ExitOK = 0
	// ExitRejected: one or more routers, middlewares or services were
	// rejected, the SSO config has errors, or Envoy rejected the config.
	ExitRejected = 1
	// ExitError: a usage error, an input that could not be loaded, or a
	// snapshot build error.
	ExitError = 2
)

// serverOnlyEnv are the settings only the running server uses (its
// listeners, the xDS mTLS files, the docker event loop). Check mode ignores
// them, so a value that is only valid inside the deployment (or a partial
// mTLS setup) cannot fail a check.
var serverOnlyEnv = map[string]bool{
	"XDS_PORT":               true,
	"XDS_TLS_CERT_FILE":      true,
	"XDS_TLS_KEY_FILE":       true,
	"XDS_TLS_CLIENT_CA_FILE": true,
	"INFO_ENDPOINT_ENABLED":  true,
	"INFO_PORT":              true,
	"METRICS_ENABLED":        true,
	"METRICS_PORT":           true,
	"RESYNC_INTERVAL":        true,
	"DOCKER_EVENT_DEBOUNCE":  true,
}

const usage = `Usage: envoy-control-plane check [flags]
       envoy-control-plane --check [flags]

Validate configuration without running the control plane: load the same
environment settings (BASE_DOMAIN, ports, entrypoints, STATIC_CONFIG_PATH,
SSO_CONFIG_PATH, PLUGINS_CONFIG_PATH, DOCKER_NETWORK, ...), static routes,
SSO profiles, the plugin catalog and docker-compose labels and/or live containers, build the xDS snapshot exactly
as the running control plane would, and report every accepted and rejected
router.

Flags:
  --static PATH           static routes YAML (overrides STATIC_CONFIG_PATH)
  --sso PATH              SSO profiles YAML (overrides SSO_CONFIG_PATH)
  --plugins PATH          plugin catalog YAML (overrides PLUGINS_CONFIG_PATH)
  --envoy-version X.Y.Z   exact version of the Envoy the config is for
                          (overrides ENVOY_VERSION); dynamic_module plugins
                          require it
  --compose PATH          docker-compose file; repeat to merge files like
                          docker compose -f a -f b
  --compose-project NAME  compose project name for generated container names
                          (default: the files' top-level name, else the first
                          file's directory name)
  --docker                also list the live docker daemon's containers once
                          (DOCKER_HOST)
  --dump json|yaml        dump the generated xDS resources
  --dump-file PATH        where to write the dump (default "-": stdout; the
                          report then goes to stderr)
  --envoy-bin PATH        also run "envoy --mode validate" on the generated
                          config (default $ENVOY_BIN); dynamic_module
                          plugins are validated with a do-nothing filter in
                          their place (check never loads native code)
  --envoy-timeout DUR     time limit for envoy --mode validate (default 60s)
  --report text|json      report format (default text)
  -v, --verbose           log discovery and build details to stderr
  -h, --help              show this help

Exit codes:
  0  built, nothing rejected (and Envoy validation passed, if requested)
  1  something was rejected, the SSO config or plugin catalog has errors,
     or Envoy rejected the config
  2  usage error, an input could not be loaded (missing file, bad YAML,
     compose parse or interpolation error, docker unreachable with
     --docker), or the snapshot build failed
`

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

type options struct {
	static, sso    *string
	plugins        *string
	envoyVersion   *string
	composeFiles   stringList
	composeProject string
	docker         bool
	dump, dumpFile string
	envoyBin       string
	envoyTimeout   time.Duration
	report         string
	verbose        bool
}

// Run runs the check command with args (the arguments after "check") and
// returns its exit code. lookup reads the environment (os.LookupEnv).
func Run(args []string, stdout, stderr io.Writer, lookup compose.LookupFunc) int {
	opts, code, ok := parseFlags(args, stdout, stderr, lookup)
	if !ok {
		return code
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if opts.verbose {
		logger = slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "check: "+format+"\n", a...)
		return ExitError
	}

	cfg, err := config.LoadFrom(func(k string) string {
		if serverOnlyEnv[k] {
			return ""
		}
		if k == "ENVOY_VERSION" && opts.envoyVersion != nil {
			return *opts.envoyVersion
		}
		v, _ := lookup(k)
		return v
	})
	if err != nil {
		return fail("loading config: %v", err)
	}
	if opts.static != nil {
		cfg.StaticConfigPath = *opts.static
	}
	if opts.sso != nil {
		cfg.SSOConfigPath = *opts.sso
	}
	if opts.plugins != nil {
		cfg.PluginsConfigPath = *opts.plugins
	}

	staticRoutes, staticRejected, err := staticconfig.Load(cfg.StaticConfigPath)
	if err != nil {
		return fail("loading static config: %v", err)
	}

	var containers []container.Summary
	composeNames := map[string]bool{}
	if len(opts.composeFiles) > 0 {
		p, err := compose.Load(opts.composeFiles, opts.composeProject, lookup)
		if err != nil {
			return fail("loading compose files: %v", err)
		}
		cs, err := p.Containers(cfg.DockerNetwork)
		if err != nil {
			return fail("compose: %v", err)
		}
		for _, c := range cs {
			composeNames[strings.TrimPrefix(c.Names[0], "/")] = true
		}
		containers = append(containers, cs...)
	}
	var replaced []string
	if opts.docker {
		live, err := listLive(cfg, logger)
		if err != nil {
			return fail("docker: %v", err)
		}
		// A compose service replaces the live container of the same name
		// when it is deployed, so the live one is left out.
		for _, c := range live {
			name := containerName(c)
			if composeNames[name] {
				replaced = append(replaced, name)
				continue
			}
			containers = append(containers, c)
		}
	}

	// The same discovery and build as the running control plane, with
	// every plugin at retry attempt 0: once the control plane retried
	// a plugin Envoy could not load (e.g. once per new remote module), its
	// /api/state version differs from this one.
	discovered := dockerwatch.Discover(containers, cfg.DockerNetwork, logger)
	ssoCfg := sso.NewLoader(cfg.SSOConfigPath, logger).Current()
	pluginCfg := plugins.NewLoader(cfg.PluginsConfigPath, plugins.Options{EnvoyVersion: cfg.EnvoyVersion}, logger).Current()
	res, err := pipeline.Build(pipeline.SnapshotConfig(&cfg, logger), pipeline.Inputs{
		Docker:         discovered,
		StaticRoutes:   staticRoutes,
		StaticRejected: staticRejected,
		SSO:            ssoCfg,
		Plugins:        pluginCfg,
	}, logger)
	if err != nil {
		return fail("building snapshot: %v", err)
	}
	version, err := xds.SnapshotVersion(res.Snapshot)
	if err != nil {
		return fail("versioning snapshot: %v", err)
	}

	rep := newReport(&cfg, discovered, res, version, composeNames)
	rep.ReplacedContainers = replaced
	rep.Errors = append(rep.Errors, ssoErrors(ssoCfg)...)
	rep.Errors = append(rep.Errors, pluginErrors(pluginCfg)...)

	reportOut := stdout
	if opts.dump != "" {
		b, err := Dump(res.Snapshot, version, opts.dump)
		if err != nil {
			return fail("dump: %v", err)
		}
		if opts.dumpFile == "-" {
			reportOut = stderr
			if _, err := stdout.Write(b); err != nil {
				return fail("dump: %v", err)
			}
		} else if err := os.WriteFile(opts.dumpFile, b, 0o644); err != nil {
			return fail("dump: %v", err)
		}
	}

	if opts.envoyBin != "" {
		ev, err := validateWithEnvoy(opts.envoyBin, opts.envoyTimeout, res)
		if err != nil {
			return fail("envoy validate: %v", err)
		}
		rep.EnvoyValidate = ev
	}

	if opts.report == "json" {
		err = rep.writeJSON(reportOut)
	} else {
		err = rep.writeText(reportOut)
	}
	if err != nil {
		return fail("writing report: %v", err)
	}
	if len(rep.Rejections) > 0 || len(rep.Errors) > 0 || (rep.EnvoyValidate != nil && !rep.EnvoyValidate.Passed) {
		return ExitRejected
	}
	return ExitOK
}

// parseFlags parses args; ok false means return code right away (help or
// a usage error, already printed).
func parseFlags(args []string, stdout, stderr io.Writer, lookup compose.LookupFunc) (options, int, bool) {
	var opts options
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var static, ssoPath, pluginsPath, envoyVersion string
	fs.StringVar(&static, "static", "", "")
	fs.StringVar(&ssoPath, "sso", "", "")
	fs.StringVar(&pluginsPath, "plugins", "", "")
	fs.StringVar(&envoyVersion, "envoy-version", "", "")
	fs.Var(&opts.composeFiles, "compose", "")
	fs.StringVar(&opts.composeProject, "compose-project", "", "")
	fs.BoolVar(&opts.docker, "docker", false, "")
	fs.StringVar(&opts.dump, "dump", "", "")
	fs.StringVar(&opts.dumpFile, "dump-file", "-", "")
	envoyBin, _ := lookup("ENVOY_BIN")
	fs.StringVar(&opts.envoyBin, "envoy-bin", envoyBin, "")
	fs.DurationVar(&opts.envoyTimeout, "envoy-timeout", 60*time.Second, "")
	fs.StringVar(&opts.report, "report", "text", "")
	fs.BoolVar(&opts.verbose, "v", false, "")
	fs.BoolVar(&opts.verbose, "verbose", false, "")

	usageErr := func(format string, a ...any) (options, int, bool) {
		fmt.Fprintf(stderr, "check: "+format+"\n\n%s", append(a, usage)...)
		return opts, ExitError, false
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return opts, ExitOK, false
		}
		return usageErr("%v", err)
	}
	if fs.NArg() > 0 {
		return usageErr("unexpected argument %q", fs.Arg(0))
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "static":
			opts.static = &static
		case "sso":
			opts.sso = &ssoPath
		case "plugins":
			opts.plugins = &pluginsPath
		case "envoy-version":
			opts.envoyVersion = &envoyVersion
		}
	})
	if opts.envoyVersion != nil {
		v, err := plugins.ParseEnvoyVersion(envoyVersion)
		if err != nil {
			return usageErr("--envoy-version: %v", err)
		}
		opts.envoyVersion = &v
	}
	switch opts.dump {
	case "", "json", "yaml":
	default:
		return usageErr("--dump must be json or yaml, got %q", opts.dump)
	}
	switch opts.report {
	case "text", "json":
	default:
		return usageErr("--report must be text or json, got %q", opts.report)
	}
	if opts.dumpFile == "" {
		return usageErr("--dump-file must not be empty (use - for stdout)")
	}
	if opts.envoyTimeout <= 0 {
		return usageErr("--envoy-timeout must be positive")
	}
	return opts, ExitOK, true
}

// listLive lists the live docker daemon's containers once.
func listLive(cfg config.Config, logger *slog.Logger) ([]container.Summary, error) {
	w, err := dockerwatch.New(cfg.DockerHost, cfg.DockerNetwork, cfg.ResyncInterval, 0, logger)
	if err != nil {
		return nil, err
	}
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return w.ListContainers(ctx)
}

func containerName(c container.Summary) string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	return c.ID
}

// ssoErrors lists what is wrong with the SSO config: the file failing to
// load (every sso-labeled router is then rejected, as at runtime) and each
// invalid profile.
func ssoErrors(c *sso.Config) []string {
	if c == nil {
		return nil
	}
	if c.LoadErr != nil {
		return []string{model.RedactSecrets("sso: " + c.LoadErr.Error() + " (every sso-labeled router is rejected)")}
	}
	var out []string
	for _, name := range sortedKeys(c.Invalid) {
		out = append(out, model.RedactSecrets(fmt.Sprintf("sso: profile %q is invalid: %v", name, c.Invalid[name])))
	}
	return out
}

// pluginErrors lists what is wrong with the plugin catalog: the file failing
// to load (every router using a plugin middleware is then rejected, as at
// runtime) and each invalid entry.
func pluginErrors(c *plugins.Config) []string {
	if c == nil {
		return nil
	}
	if c.LoadErr != nil {
		return []string{model.RedactSecrets("plugins: " + c.LoadErr.Error() + " (every router using a plugin middleware is rejected)")}
	}
	var out []string
	for _, name := range sortedKeys(c.Invalid) {
		out = append(out, model.RedactSecrets(fmt.Sprintf("plugins: entry %q is invalid: %v", name, c.Invalid[name])))
	}
	return out
}

// EnvoyResult is the outcome of the Envoy validation.
type EnvoyResult struct {
	Binary string `json:"binary"`
	Passed bool   `json:"passed"`
	// PlaceholderSecrets are the SDS secret files referenced by the
	// config that do not exist here, validated with placeholders.
	PlaceholderSecrets []string `json:"placeholder_secrets,omitempty"`
	// PlaceholderPlugins are the local Wasm plugin modules referenced by
	// the config that do not exist here, validated with a do-nothing
	// placeholder module.
	PlaceholderPlugins []string `json:"placeholder_plugins,omitempty"`
	// UnvalidatedDynamicModules are the dynamic_module plugins, as
	// "<plugin> (lib<module>.so)": Envoy validated the config with a
	// do-nothing filter in their place, never loading (or validating) the
	// native modules themselves.
	UnvalidatedDynamicModules []string `json:"unvalidated_dynamic_modules,omitempty"`
	// Output is Envoy's output (only kept when it failed).
	Output string `json:"output,omitempty"`
}

func validateWithEnvoy(bin string, timeout time.Duration, res pipeline.Result) (*EnvoyResult, error) {
	dir, err := os.MkdirTemp("", "envoy-check-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// The SSO secrets' sds_path files and the plugin catalog's local Wasm
	// modules live in the Envoy container, not here: missing ones are
	// replaced by placeholders. Dynamic modules are never loaded here
	// (xds.StaticBootstrap replaces them).
	var placeholders, pluginPlaceholders []string
	var placeholderErr error
	v, err := xds.EnvoyValidate(ctx, bin, dir, res.Snapshot, func(b *bootstrapv3.Bootstrap) {
		placeholders, placeholderErr = xds.PlaceholderMissingSDSFiles(b, dir)
		if placeholderErr == nil {
			pluginPlaceholders, placeholderErr = xds.PlaceholderMissingPluginFiles(b, dir)
		}
	})
	if placeholderErr != nil {
		return nil, placeholderErr
	}
	if err != nil {
		return nil, err
	}
	out := &EnvoyResult{Binary: bin, Passed: v.Passed, PlaceholderSecrets: placeholders, PlaceholderPlugins: pluginPlaceholders, UnvalidatedDynamicModules: v.DynamicModules}
	if !v.Passed {
		out.Output = strings.TrimSpace(string(v.Output))
	}
	return out, nil
}
