package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	vault "github.com/hashicorp/vault/api"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

var version = "dev"

type config struct {
	mount          string
	role           string
	principal      string
	ttl            string
	sourceIP       string
	node           string
	kubeconfig     string
	ticket         string
	ci             string
	hostCAMount    string
	hostCAFile     string
	knownHosts     string
	kongSecretPath string
	configFile     string
	port           string
}

type kongConfig struct {
	URL         string
	APIKey      string
	BearerToken string
}

type snowField struct {
	DisplayValue string `json:"display_value"`
	Value        string `json:"value"`
}

type snowChangeResponse struct {
	Result []struct {
		Number    snowField `json:"number"`
		State     snowField `json:"state"`
		Approval  snowField `json:"approval"`
		CmdbCI    snowField `json:"cmdb_ci"`
		StartDate snowField `json:"start_date"`
		EndDate   snowField `json:"end_date"`
	} `json:"result"`
}

func main() {
	cfg := parseFlags()

	// 1. Initialize & authenticate Vault client
	vaultCfg := vault.DefaultConfig()
	if err := vaultCfg.ReadEnvironment(); err != nil {
		log.Fatalf("failed to read Vault environment: %v", err)
	}
	vaultNamespace, err := applyVaultConfigFromFile(vaultCfg, cfg.configFile)
	if err != nil {
		log.Fatalf("failed to load config file: %v", err)
	}
	vaultClient, err := vault.NewClient(vaultCfg)
	if err != nil {
		log.Fatalf("failed to create Vault client: %v", err)
	}
	if vaultNamespace != "" {
		vaultClient.SetNamespace(vaultNamespace)
	}
	if err := ensureVaultToken(vaultClient); err != nil {
		log.Fatalf("vault authentication failed: %v", err)
	}

	// 2. Fetch Kong service account credentials from Vault KV v2 and validate CHG + CI + window
	if cfg.ticket != "" {
		kongCfg, err := fetchKongConfigFromVault(vaultClient, cfg.kongSecretPath)
		if err != nil {
			log.Fatalf("failed to load Kong config from Vault: %v", err)
		}
		endUTC, err := validateChangeWithSnow(context.Background(), kongCfg, cfg.ticket, cfg.ci)
		if err != nil {
			log.Fatalf("ServiceNow validation failed: %v", err)
		}
		cappedTTL, err := capTTLToWindow(cfg.ttl, endUTC)
		if err != nil {
			log.Fatalf("TTL validation failed: %v", err)
		}
		cfg.ttl = cappedTTL
	}

	// 3. Resolve node name to InternalIP via kubeconfig (skips API if already an IP)
	targetHost := resolveTarget(cfg.node, cfg.kubeconfig)

	// 4. Generate ephemeral Ed25519 key pair strictly in memory
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("failed to generate ephemeral ed25519 key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		log.Fatalf("failed to convert public key to ssh format: %v", err)
	}
	pubKeyStr := string(ssh.MarshalAuthorizedKey(sshPub))

	// 5. Sign public key with Vault SSH User CA
	signedCertStr, err := signKeyWithVault(vaultClient, cfg, pubKeyStr)
	if err != nil {
		log.Fatalf("failed to sign key with Vault: %v", err)
	}
	parsedPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(signedCertStr))
	if err != nil {
		log.Fatalf("failed to parse signed certificate from Vault: %v", err)
	}
	cert, ok := parsedPub.(*ssh.Certificate)
	if !ok {
		log.Fatalf("Vault returned a public key instead of an SSH certificate")
	}

	// 6. Connect using native Go SSH client with strict host verification
	if err := runNativeSSH(vaultClient, priv, cert, cfg, targetHost); err != nil {
		log.Fatalf("ssh execution failed: %v", err)
	}
}

type boolFlag interface {
	IsBoolFlag() bool
}

// reorderFlags moves flags that appear after positional arguments ahead of them
// so Go's stdlib flag package parses `oc breakglass <node> --ticket CHG...` properly.
func reorderFlags(fs *flag.FlagSet, args []string) []string {
	var flags, positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if len(positionals) == 0 {
				positionals = append(positionals, args[i:]...)
			} else {
				positionals = append(positionals, args[i+1:]...)
			}
			break
		}
		if len(arg) > 1 && strings.HasPrefix(arg, "-") {
			trimmed := strings.TrimLeft(arg, "-")
			if name, _, hasEq := strings.Cut(trimmed, "="); hasEq {
				flags = append(flags, arg)
				_ = name
				continue
			}
			f := fs.Lookup(trimmed)
			flags = append(flags, arg)
			if f != nil {
				if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
					continue
				}
				if i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
			continue
		}
		positionals = append(positionals, arg)
	}
	return append(flags, positionals...)
}

func newFlagSet(cfg *config, showVersion *bool) *flag.FlagSet {
	fs := flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	fs.BoolVar(showVersion, "version", false, "Print version and exit")

	fs.StringVar(&cfg.mount, "mount", "ssh-ocp-core", "Vault SSH secrets engine mount path")
	fs.StringVar(&cfg.role, "role", "breakglass-core", "Vault SSH signing role name")
	fs.StringVar(&cfg.principal, "principal", "core", "SSH certificate valid principal (user)")
	fs.StringVar(&cfg.ttl, "ttl", "10m", "Requested certificate TTL (capped by ServiceNow end_date and Vault role max_ttl)")
	fs.StringVar(&cfg.sourceIP, "source-address", "", "Optional source-address CIDR critical option")
	fs.StringVar(&cfg.node, "node", "", "OpenShift node name or IP address")
	fs.StringVar(&cfg.kubeconfig, "kubeconfig", "", "Path to kubeconfig (defaults to KUBECONFIG or ~/.kube/config)")
	fs.StringVar(&cfg.ticket, "ticket", "", "ServiceNow change ticket ID (e.g., CHG0012345) validated via Kong and embedded in key_id")
	fs.StringVar(&cfg.ci, "ci", "", "ServiceNow Configuration Item (CI) / cluster name to validate against the CHG")
	fs.StringVar(&cfg.kongSecretPath, "kong-secret-path", "secret/data/ocp-breakglass/kong", "Vault KV v2 path containing Kong URL and service account credentials")
	fs.StringVar(&cfg.hostCAMount, "host-ca-mount", "", "Vault SSH secrets engine mount path for Host CA verification (e.g., ssh-ocp-host)")
	fs.StringVar(&cfg.hostCAFile, "host-ca-file", "", "Optional local file containing the Vault SSH Host CA public key")
	fs.StringVar(&cfg.knownHosts, "known-hosts", "", "Path to known_hosts file (defaults to ~/.ssh/known_hosts)")
	fs.StringVar(&cfg.configFile, "config", "", "Path to Vault config file (defaults to ~/.config/oc-vault-ssh/config)")
	fs.StringVar(&cfg.port, "port", "22", "Target SSH port")
	return fs
}

func parseFlags() config {
	var cfg config
	var showVersion bool
	fs := newFlagSet(&cfg, &showVersion)
	_ = fs.Parse(reorderFlags(fs, os.Args[1:]))

	if showVersion {
		fmt.Printf("oc-breakglass %s\n", version)
		os.Exit(0)
	}

	// Allow positional usage: oc breakglass worker-01 --ticket CHG...
	if cfg.node == "" && fs.NArg() > 0 {
		cfg.node = fs.Arg(0)
		if fs.NArg() > 1 {
			log.Fatalf("unexpected extra arguments: %v", fs.Args()[1:])
		}
	} else if cfg.node != "" && fs.NArg() > 0 {
		log.Fatalf("unexpected extra arguments: %v", fs.Args())
	}
	if cfg.node == "" {
		log.Fatal("usage: oc breakglass <node-name-or-ip> [flags]")
	}
	return cfg
}

// loadConfigFile reads a simple key=value config file.
// If path is empty, it checks ~/.config/oc-vault-ssh/config and ignores a missing file.
func loadConfigFile(path string) (map[string]string, error) {
	explicit := path != ""
	if !explicit {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil
		}
		path = filepath.Join(home, ".config", "oc-vault-ssh", "config")
	}

	f, err := os.Open(path)
	if err != nil {
		if !explicit && os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to open config file %q: %w", path, err)
	}
	defer f.Close()

	values := make(map[string]string)
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("invalid line %d in %q: expected key=value", lineNum, path)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if key != "" {
			values[key] = val
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read config file %q: %w", path, err)
	}
	return values, nil
}

// applyVaultConfigFromFile fills Vault connection settings from the config file
// when the corresponding environment variables are not set.
// It returns a Vault namespace to apply on the client if configured.
func applyVaultConfigFromFile(vaultCfg *vault.Config, cfgPath string) (string, error) {
	vals, err := loadConfigFile(cfgPath)
	if err != nil {
		return "", err
	}
	if len(vals) == 0 {
		return "", nil
	}

	if os.Getenv("VAULT_ADDR") == "" {
		if addr := vals["vault_addr"]; addr != "" {
			vaultCfg.Address = addr
		}
	}
	if os.Getenv("VAULT_CACERT") == "" {
		if cacert := vals["vault_cacert"]; cacert != "" {
			if err := vaultCfg.ConfigureTLS(&vault.TLSConfig{CACert: cacert}); err != nil {
				return "", fmt.Errorf("invalid vault_cacert in config file: %w", err)
			}
		}
	}
	if os.Getenv("VAULT_NAMESPACE") == "" {
		return vals["vault_namespace"], nil
	}
	return "", nil
}

func readTokenFile() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(home, ".vault-token"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func ensureVaultToken(client *vault.Client) error {
	// 1. VAULT_TOKEN environment variable (already loaded by vault.NewClient)
	if client.Token() != "" {
		return nil
	}

	// 2. ~/.vault-token file written by `vault login`
	if tok := readTokenFile(); tok != "" {
		client.SetToken(tok)
		return nil
	}

	// 3. AppRole credentials from environment variables
	roleID := os.Getenv("VAULT_ROLE_ID")
	secretID := os.Getenv("VAULT_SECRET_ID")
	if roleID != "" && secretID != "" {
		resp, err := client.Logical().Write("auth/approle/login", map[string]interface{}{
			"role_id":   roleID,
			"secret_id": secretID,
		})
		if err != nil {
			return fmt.Errorf("approle login error: %w", err)
		}
		if resp == nil || resp.Auth == nil || resp.Auth.ClientToken == "" {
			return fmt.Errorf("approle login returned empty token")
		}
		client.SetToken(resp.Auth.ClientToken)
		return nil
	}

	// 4. Interactive hidden prompt (e.g., token copied from Vault Web UI after LDAP + RSA MFA)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "Enter Vault token (input hidden): ")
		raw, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return fmt.Errorf("failed to read Vault token from terminal: %w", err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return fmt.Errorf("empty Vault token entered")
		}
		client.SetToken(tok)
		return nil
	}

	return fmt.Errorf("no Vault token found (set VAULT_TOKEN, create ~/.vault-token, set VAULT_ROLE_ID and VAULT_SECRET_ID, or run interactively)")
}

func fetchKongConfigFromVault(client *vault.Client, secretPath string) (kongConfig, error) {
	secret, err := client.Logical().Read(secretPath)
	if err != nil {
		return kongConfig{}, fmt.Errorf("failed to read Kong config from Vault at %s: %w", secretPath, err)
	}
	if secret == nil || secret.Data == nil {
		return kongConfig{}, fmt.Errorf("no secret found at Vault path %s", secretPath)
	}

	// Handle KV v2 nested "data" map (also works seamlessly with KV v1)
	data := secret.Data
	if nested, ok := secret.Data["data"].(map[string]interface{}); ok {
		data = nested
	}

	urlStr, _ := data["url"].(string)
	if strings.TrimSpace(urlStr) == "" {
		return kongConfig{}, fmt.Errorf("missing 'url' field in Vault secret %s", secretPath)
	}

	apiKey, _ := data["api_key"].(string)
	bearer, _ := data["bearer_token"].(string)

	return kongConfig{
		URL:         strings.TrimRight(strings.TrimSpace(urlStr), "/"),
		APIKey:      strings.TrimSpace(apiKey),
		BearerToken: strings.TrimSpace(bearer),
	}, nil
}

// parseSnowUTC parses ServiceNow timestamp strings into UTC.
func parseSnowUTC(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	layouts := []string{
		"2006-01-02 15:04:05",
		time.RFC3339,
		"2006-01-02T15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.ParseInLocation(layout, raw, time.UTC); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized ServiceNow timestamp format: %q", raw)
}

func validateChangeWithSnow(ctx context.Context, kongCfg kongConfig, ticket, expectedCI string) (time.Time, error) {
	u, err := url.Parse(kongCfg.URL + "/api/now/table/change_request")
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid Kong URL from Vault: %w", err)
	}
	q := u.Query()
	q.Set("sysparm_query", fmt.Sprintf("number=%s", ticket))
	q.Set("sysparm_display_value", "all")
	q.Set("sysparm_fields", "number,state,approval,cmdb_ci,start_date,end_date")
	q.Set("sysparm_limit", "1")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("Accept", "application/json")

	if kongCfg.APIKey != "" {
		req.Header.Set("apikey", kongCfg.APIKey)
	}
	if kongCfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+kongCfg.BearerToken)
	}

	httpClient := &http.Client{Timeout: 10 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to reach ServiceNow via Kong: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return time.Time{}, fmt.Errorf("Kong/ServiceNow returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	var snowResp snowChangeResponse
	if err := json.NewDecoder(resp.Body).Decode(&snowResp); err != nil {
		return time.Time{}, fmt.Errorf("failed to decode ServiceNow response: %w", err)
	}
	if len(snowResp.Result) == 0 {
		return time.Time{}, fmt.Errorf("change ticket %s not found in ServiceNow", ticket)
	}

	chg := snowResp.Result[0]

	// 1. Check approval status
	if !strings.EqualFold(chg.Approval.Value, "approved") &&
		!strings.EqualFold(chg.Approval.DisplayValue, "approved") {
		return time.Time{}, fmt.Errorf("change %s is not approved (current approval: %q, state: %q)",
			chg.Number.DisplayValue, chg.Approval.DisplayValue, chg.State.DisplayValue)
	}

	// 2. Check CI match (if --ci was provided)
	if expectedCI != "" {
		actualCI := strings.TrimSpace(chg.CmdbCI.DisplayValue)
		if !strings.EqualFold(actualCI, strings.TrimSpace(expectedCI)) {
			return time.Time{}, fmt.Errorf("CI mismatch for %s: ticket CI is %q, expected %q",
				chg.Number.DisplayValue, actualCI, expectedCI)
		}
	}

	// 3. Verify current UTC time is inside [start_date, end_date]
	if chg.StartDate.Value == "" || chg.EndDate.Value == "" {
		return time.Time{}, fmt.Errorf("change %s is missing start_date or end_date", chg.Number.DisplayValue)
	}
	startUTC, err := parseSnowUTC(chg.StartDate.Value)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid start_date for %s: %w", chg.Number.DisplayValue, err)
	}
	endUTC, err := parseSnowUTC(chg.EndDate.Value)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid end_date for %s: %w", chg.Number.DisplayValue, err)
	}

	nowUTC := time.Now().UTC()
	if nowUTC.Before(startUTC) {
		return time.Time{}, fmt.Errorf("change %s window has not started yet (now: %s, start: %s)",
			chg.Number.DisplayValue, nowUTC.Format(time.RFC3339), startUTC.Format(time.RFC3339))
	}
	if nowUTC.After(endUTC) {
		return time.Time{}, fmt.Errorf("change %s window has already expired (now: %s, end: %s)",
			chg.Number.DisplayValue, nowUTC.Format(time.RFC3339), endUTC.Format(time.RFC3339))
	}

	fmt.Fprintf(os.Stderr, "ServiceNow check passed: %s approved for CI '%s' (UTC window: %s to %s)\n",
		chg.Number.DisplayValue, chg.CmdbCI.DisplayValue,
		startUTC.Format(time.RFC3339), endUTC.Format(time.RFC3339))
	return endUTC, nil
}

func capTTLToWindow(requestedTTL string, endUTC time.Time) (string, error) {
	reqDur, err := time.ParseDuration(requestedTTL)
	if err != nil {
		return "", fmt.Errorf("invalid --ttl value %q: %w", requestedTTL, err)
	}

	remaining := time.Until(endUTC)
	if remaining <= 0 {
		return "", fmt.Errorf("change window has no remaining time (ended at %s)", endUTC.Format(time.RFC3339))
	}

	if reqDur > remaining {
		capped := remaining.Truncate(time.Second)
		if capped < time.Second {
			return "", fmt.Errorf("less than 1 second remaining in change window")
		}
		fmt.Fprintf(os.Stderr, "Capping requested TTL %s -> %s (change window ends at %s)\n",
			requestedTTL, capped.String(), endUTC.Format(time.RFC3339))
		return capped.String(), nil
	}
	return requestedTTL, nil
}

func resolveTarget(target, kubeconfigFlag string) string {
	if target == "" || net.ParseIP(target) != nil {
		return target
	}

	kubeconfig := kubeconfigFlag
	if kubeconfig == "" {
		kubeconfig = os.Getenv("KUBECONFIG")
	}
	if kubeconfig == "" {
		if home, err := os.UserHomeDir(); err == nil {
			kubeconfig = filepath.Join(home, ".kube", "config")
		}
	}

	restCfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warn: kubeconfig unavailable (%v); using '%s' directly\n", err, target)
		return target
	}
	restCfg.Timeout = 3 * time.Second

	clientset, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warn: failed to init k8s client (%v); using '%s' directly\n", err, target)
		return target
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	node, err := clientset.CoreV1().Nodes().Get(ctx, target, metav1.GetOptions{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "warn: apiserver lookup failed for '%s' (%v); falling back to raw host\n", target, err)
		return target
	}

	for _, addr := range node.Status.Addresses {
		if addr.Type == corev1.NodeInternalIP {
			fmt.Fprintf(os.Stderr, "Resolved node '%s' -> %s\n", target, addr.Address)
			return addr.Address
		}
	}
	return target
}

func signKeyWithVault(client *vault.Client, cfg config, pubKeyStr string) (string, error) {
	path := fmt.Sprintf("%s/sign/%s", strings.Trim(cfg.mount, "/"), cfg.role)

	localUser := os.Getenv("USER")
	if localUser == "" {
		localUser = "unknown"
	}
	keyID := fmt.Sprintf("user=%s;node=%s", localUser, cfg.node)
	if cfg.ticket != "" {
		cleanTicket := strings.ReplaceAll(strings.TrimSpace(cfg.ticket), " ", "_")
		keyID = fmt.Sprintf("ticket=%s;%s", cleanTicket, keyID)
	}

	payload := map[string]interface{}{
		"public_key":       pubKeyStr,
		"valid_principals": cfg.principal,
		"ttl":              cfg.ttl,
		"key_id":           keyID,
	}
	if cfg.sourceIP != "" {
		payload["critical_options"] = map[string]string{
			"source-address": cfg.sourceIP,
		}
	}

	secret, err := client.Logical().Write(path, payload)
	if err != nil {
		return "", err
	}
	if secret == nil || secret.Data == nil {
		return "", fmt.Errorf("empty response from Vault at %s", path)
	}
	signedKey, ok := secret.Data["signed_key"].(string)
	if !ok || signedKey == "" {
		return "", fmt.Errorf("missing signed_key in Vault response")
	}
	return signedKey, nil
}

// buildHostKeyCallback returns a strict ssh.HostKeyCallback using:
// 1. Vault SSH Host CA file (--host-ca-file), or
// 2. Vault SSH Host CA fetched live from --host-ca-mount, or
// 3. Standard known_hosts file (--known-hosts or ~/.ssh/known_hosts).
func buildHostKeyCallback(vaultClient *vault.Client, cfg config) (ssh.HostKeyCallback, error) {
	var caPubKeyBytes []byte
	var err error

	if cfg.hostCAFile != "" {
		caPubKeyBytes, err = os.ReadFile(cfg.hostCAFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read --host-ca-file %q: %w", cfg.hostCAFile, err)
		}
	} else if cfg.hostCAMount != "" {
		path := fmt.Sprintf("%s/config/ca", strings.Trim(cfg.hostCAMount, "/"))
		secret, err := vaultClient.Logical().Read(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read Vault Host CA at %s: %w", path, err)
		}
		if secret == nil || secret.Data == nil {
			return nil, fmt.Errorf("empty response when reading Vault Host CA at %s", path)
		}
		pubStr, ok := secret.Data["public_key"].(string)
		if !ok || strings.TrimSpace(pubStr) == "" {
			return nil, fmt.Errorf("Vault Host CA public_key missing at %s", path)
		}
		caPubKeyBytes = []byte(pubStr)
	}

	if len(caPubKeyBytes) > 0 {
		caPubKey, _, _, _, err := ssh.ParseAuthorizedKey(caPubKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse Host CA public key: %w", err)
		}
		checker := &ssh.CertChecker{
			IsHostAuthority: func(auth ssh.PublicKey, address string) bool {
				return string(auth.Marshal()) == string(caPubKey.Marshal())
			},
		}
		fmt.Fprintf(os.Stderr, "Host verification: Vault SSH Host CA enabled\n")
		return checker.CheckHostKey, nil
	}

	khPath := cfg.knownHosts
	if khPath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("cannot determine home directory for known_hosts: %w", err)
		}
		khPath = filepath.Join(home, ".ssh", "known_hosts")
	}

	cb, err := knownhosts.New(khPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load known_hosts %q: %w (hint: pass --host-ca-mount for Vault Host CA verification)", khPath, err)
	}
	fmt.Fprintf(os.Stderr, "Host verification: using known_hosts (%s)\n", khPath)
	return cb, nil
}

func runNativeSSH(vaultClient *vault.Client, priv ed25519.PrivateKey, cert *ssh.Certificate, cfg config, targetHost string) error {
	baseSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return fmt.Errorf("failed to create base signer: %w", err)
	}
	certSigner, err := ssh.NewCertSigner(cert, baseSigner)
	if err != nil {
		return fmt.Errorf("failed to create certificate signer: %w", err)
	}

	hostKeyCallback, err := buildHostKeyCallback(vaultClient, cfg)
	if err != nil {
		return fmt.Errorf("host key verification setup failed: %w", err)
	}

	sshCfg := &ssh.ClientConfig{
		User: cfg.principal,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(certSigner),
		},
		HostKeyCallback: hostKeyCallback,
		Timeout:         15 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	addr := net.JoinHostPort(targetHost, cfg.port)
	fmt.Fprintf(os.Stderr, "Connecting to %s@%s with Vault cert (serial: %d, key_id: %s, ttl: %s)...\n",
		cfg.principal, addr, cert.Serial, cert.KeyId, cfg.ttl)

	dialer := net.Dialer{Timeout: 15 * time.Second}
	netConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("tcp dial to %s failed: %w", addr, err)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(netConn, addr, sshCfg)
	if err != nil {
		_ = netConn.Close()
		return fmt.Errorf("ssh handshake failed: %w", err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	go func() {
		<-ctx.Done()
		_ = client.Close()
	}()

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("failed to create ssh session: %w", err)
	}
	defer session.Close()

	session.Stdin = os.Stdin
	session.Stdout = os.Stdout
	session.Stderr = os.Stderr

	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		oldState, err := term.MakeRaw(fd)
		if err != nil {
			return fmt.Errorf("failed to set terminal raw mode: %w", err)
		}
		defer func() { _ = term.Restore(fd, oldState) }()

		width, height, err := term.GetSize(fd)
		if err != nil {
			width, height = 80, 24
		}
		termType := os.Getenv("TERM")
		if termType == "" {
			termType = "xterm-256color"
		}
		modes := ssh.TerminalModes{
			ssh.ECHO:          1,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}
		if err := session.RequestPty(termType, height, width, modes); err != nil {
			return fmt.Errorf("failed to request PTY: %w", err)
		}

		winch := make(chan os.Signal, 1)
		signal.Notify(winch, syscall.SIGWINCH)
		defer signal.Stop(winch)
		go func() {
			for range winch {
				if w, h, err := term.GetSize(fd); err == nil {
					_ = session.WindowChange(h, w)
				}
			}
		}()
	}

	if err := session.Shell(); err != nil {
		return fmt.Errorf("failed to start remote shell: %w", err)
	}
	return session.Wait()
}
