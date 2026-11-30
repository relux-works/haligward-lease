package cli

import (
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"time"

	"github.com/relux-works/haligward-lease/internal/lease"
	"github.com/relux-works/haligward-lease/internal/pantheon"
)

func runToken(args []string, stdout, stderr io.Writer) int {
	_ = stderr
	if len(args) < 1 {
		return writeCLIError(stdout, "cli", "", "invalid_request")
	}
	switch args[0] {
	case "issue":
		return runTokenIssue(args[1:], stdout)
	case "verify":
		return runTokenVerify(args[1:], stdout)
	case "keygen":
		return runTokenKeygen(args[1:], stdout)
	default:
		return writeCLIError(stdout, "cli", "", "invalid_request")
	}
}

func runTokenKeygen(args []string, stdout io.Writer) int {
	flags, err := parseFlags(args, []string{"--priv-out", "--pub-out"}, []string{"--json"})
	if err != nil || !flags.bools["--json"] {
		return writeCLIError(stdout, "token.keygen", "", "invalid_request")
	}
	privOut, okPriv := flags.values["--priv-out"]
	pubOut, okPub := flags.values["--pub-out"]
	if !okPriv || !okPub || privOut == "" || pubOut == "" {
		return writeCLIError(stdout, "token.keygen", "", "invalid_request")
	}
	privPEM, pubPEM, err := pantheon.GenerateEd25519KeypairPEM()
	if err != nil {
		return writeCLIError(stdout, "token.keygen", "", "storage_unavailable")
	}
	if err := os.WriteFile(privOut, privPEM, 0600); err != nil {
		return writeCLIError(stdout, "token.keygen", "", "storage_unavailable")
	}
	if err := os.WriteFile(pubOut, pubPEM, 0644); err != nil {
		return writeCLIError(stdout, "token.keygen", "", "storage_unavailable")
	}
	return writeResponse(stdout, lease.Response{
		Version: 1,
		Type:    "response",
		Op:      "token.keygen",
		State:   "generated",
		Data:    map[string]any{"alg": pantheon.AlgEdDSA},
	})
}

func runTokenIssue(args []string, stdout io.Writer) int {
	flags, err := parseFlags(
		args,
		[]string{"--sub", "--kind", "--role-profile", "--execution", "--supervisor", "--host", "--ttl", "--issuer", "--kid", "--jti", "--hmac-secret-file", "--ed25519-key"},
		[]string{"--json"},
	)
	if err != nil || !flags.bools["--json"] {
		return writeCLIError(stdout, "token.issue", "", "invalid_request")
	}
	sub := flags.values["--sub"]
	kind := pantheon.PrincipalKind(flags.values["--kind"])
	if !pantheon.ValidateSubject(sub) || !pantheon.ValidateKind(kind) {
		return writeCLIError(stdout, "token.issue", "", "invalid_request")
	}
	hmacFile, hasHMAC := flags.values["--hmac-secret-file"]
	edKeyFile, hasEd := flags.values["--ed25519-key"]
	if hasHMAC == hasEd {
		return writeCLIError(stdout, "token.issue", "", "invalid_request")
	}
	ttl := time.Hour
	if rawTTL, ok := flags.values["--ttl"]; ok {
		parsedNS, parseErr := ParseDuration(rawTTL)
		if parseErr != nil || parsedNS < int64(time.Second) {
			return writeCLIError(stdout, "token.issue", "", "invalid_duration")
		}
		ttl = time.Duration(parsedNS)
	}
	now := time.Now().UTC()
	issuer := flags.values["--issuer"]
	if issuer == "" {
		issuer = pantheon.DefaultIssuer
	}
	id := pantheon.PantheonIdentity{
		Issuer:      issuer,
		Subject:     sub,
		Kind:        kind,
		RoleProfile: flags.values["--role-profile"],
		Execution:   flags.values["--execution"],
		Supervisor:  flags.values["--supervisor"],
		Host:        flags.values["--host"],
		IssuedAt:    now.Unix(),
		ExpiresAt:   now.Add(ttl).Unix(),
		TokenID:     flags.values["--jti"],
	}
	kid := flags.values["--kid"]
	var token string
	if hasHMAC {
		secret, loadErr := pantheon.LoadHMACSecretFile(hmacFile)
		if loadErr != nil {
			return writeCLIError(stdout, "token.issue", "", "invalid_request")
		}
		token, err = pantheon.SignHS256(id, secret, kid)
	} else {
		priv, loadErr := pantheon.LoadEd25519PrivateKeyPEM(edKeyFile)
		if loadErr != nil {
			return writeCLIError(stdout, "token.issue", "", "invalid_request")
		}
		token, err = pantheon.SignEdDSA(id, priv, kid)
	}
	if err != nil {
		return writeCLIError(stdout, "token.issue", "", "invalid_request")
	}
	return writeResponse(stdout, lease.Response{
		Version: 1,
		Type:    "response",
		Op:      "token.issue",
		State:   "issued",
		Data:    map[string]any{"token": token, "identity": id},
	})
}

func runTokenVerify(args []string, stdout io.Writer) int {
	// Allow repeatable --ed25519-pub and --issuer flags alongside single-value flags.
	var edPubs, issuers []string
	var hmacFile, rawToken string
	seen := map[string]bool{}
	jsonFlag := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--json" {
			if jsonFlag {
				return writeCLIError(stdout, "token.verify", "", "invalid_request")
			}
			jsonFlag = true
			continue
		}
		name, val, hasVal := splitFlag(arg, args, &i)
		if !hasVal || val == "" {
			return writeCLIError(stdout, "token.verify", "", "invalid_request")
		}
		switch name {
		case "--token":
			if seen[name] {
				return writeCLIError(stdout, "token.verify", "", "invalid_request")
			}
			seen[name] = true
			rawToken = val
		case "--hmac-secret-file":
			if seen[name] {
				return writeCLIError(stdout, "token.verify", "", "invalid_request")
			}
			seen[name] = true
			hmacFile = val
		case "--ed25519-pub":
			edPubs = append(edPubs, val)
		case "--issuer":
			issuers = append(issuers, val)
		default:
			return writeCLIError(stdout, "token.verify", "", "invalid_request")
		}
	}
	if !jsonFlag || rawToken == "" || (hmacFile == "" && len(edPubs) == 0) {
		return writeCLIError(stdout, "token.verify", "", "invalid_request")
	}
	verifier, err := buildIdentityVerifier(hmacFile, edPubs, issuers)
	if err != nil {
		return writeCLIError(stdout, "token.verify", "", "invalid_request")
	}
	identity, err := verifier.Verify(context.Background(), rawToken)
	if err != nil {
		return writeCLIError(stdout, "token.verify", "", "unauthenticated")
	}
	return writeResponse(stdout, lease.Response{
		Version: 1,
		Type:    "response",
		Op:      "token.verify",
		State:   "verified",
		Data:    map[string]any{"identity": identity},
	})
}

func buildIdentityVerifier(hmacFile string, edPubEntries, issuers []string) (*pantheon.MultiKeyJWSVerifier, error) {
	var secret []byte
	var err error
	if hmacFile != "" {
		secret, err = pantheon.LoadHMACSecretFile(hmacFile)
		if err != nil {
			return nil, err
		}
	}
	var edKeys map[string]ed25519.PublicKey
	if len(edPubEntries) > 0 {
		edKeys, err = pantheon.LoadEd25519PublicKeyMap(edPubEntries)
		if err != nil {
			return nil, err
		}
	}
	return pantheon.NewMultiKeyJWSVerifier(pantheon.VerifierConfig{
		HMACSecret:     secret,
		Ed25519Keys:    edKeys,
		AllowedIssuers: issuers,
	})
}

func splitFlag(arg string, args []string, idx *int) (string, string, bool) {
	for i := 0; i < len(arg); i++ {
		if arg[i] == '=' {
			return arg[:i], arg[i+1:], true
		}
	}
	if *idx+1 >= len(args) {
		return arg, "", false
	}
	*idx++
	return arg, args[*idx], true
}
