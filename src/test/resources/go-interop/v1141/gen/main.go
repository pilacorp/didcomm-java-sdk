// Command gen produces and verifies the cross-SDK interop artifacts against go-credential-sdk v1.14.1.
// See docs/parity/interop.md for how to run it.
//
//	gen produce <inputDir> <outDir>
//	gen verify  <inputDir> <artifactDir>
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vm "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vcanchor"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	dc "github.com/pilacorp/go-credential-sdk/digitalcredential"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/statuslist"
	"github.com/pilacorp/go-credential-sdk/didcomm"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	"github.com/pilacorp/go-credential-sdk/jose/sdjwt"
)

// Fixed test keys. Never use them for anything real.
const (
	issP256 = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
	holP256 = "1111111111111111111111111111111111111111111111111111111111111111"
	issK1   = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	holK1   = "2222222222222222222222222222222222222222222222222222222222222222"
	dcSend  = "3333333333333333333333333333333333333333333333333333333333333333"
	dcRecv  = "4444444444444444444444444444444444444444444444444444444444444444"

	didIssP256 = "did:example:issuer-p256"
	didIssK1   = "did:example:issuer-k1"
	didHolP256 = "did:example:holder-p256"
	didHolK1   = "did:example:holder-k1"

	challenge = "challenge-123"
	domain    = "https://verifier.example"
	statusURI = "https://status.example/lists/1"
	typeV2    = "https://www.w3.org/ns/credentials/v2"
	typeV1    = "https://www.w3.org/2018/credentials/v1"
)

var (
	issued = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	until  = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	kbTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func p256(h string) *ecdsa.PrivateKey {
	d, _ := new(big.Int).SetString(h, 16)
	k := &ecdsa.PrivateKey{D: d}
	k.Curve = elliptic.P256()
	k.X, k.Y = k.Curve.ScalarBaseMult(d.Bytes())
	return k
}

func k1(h string) *ecdsa.PrivateKey {
	return secp256k1.PrivKeyFromBytes(must(hex.DecodeString(h))).ToECDSA()
}

func k1PubHex(h string) string {
	return hex.EncodeToString(secp256k1.PrivKeyFromBytes(must(hex.DecodeString(h))).PubKey().SerializeUncompressed())
}

func p256Signer(h string) signer.SignerProvider { return must(signer.NewP256ProviderFromHex(h)) }
func k1Signer(h string) signer.SignerProvider   { return must(signer.NewDefaultProvider(h)) }

func documents() []*vm.DIDDocument {
	p := func(id, h string) *vm.DIDDocument {
		return vm.NewDIDDocument(id, must(vm.NewP256VM(id, "key-1", &p256(h).PublicKey)))
	}
	s := func(id, h string) *vm.DIDDocument { return vm.NewDIDDocument(id, vm.NewSecp256k1VM(id, "key-1", k1PubHex(h))) }
	return []*vm.DIDDocument{p(didIssP256, issP256), s(didIssK1, issK1), p(didHolP256, holP256), s(didHolK1, holK1)}
}

var resolver = vm.NewStaticResolver(documents()...)

// ---- shared document builders ----

func claims(in string) map[string]any {
	var m map[string]any
	check(json.Unmarshal(must(os.ReadFile(filepath.Join(in, "claims.json"))), &m))
	return m
}

func inlineContext() map[string]any {
	return map[string]any{
		"@vocab": "https://example.org/vocab#",
		"raw":    map[string]any{"@id": "https://example.org/vocab#raw", "@type": "@json"},
		"rawEdge": map[string]any{"@id": "https://example.org/vocab#rawEdge", "@type": "@json"},
	}
}

func contents(in, base, id, issuer, holder string) vc.CredentialContents {
	return vc.CredentialContents{
		Context:    []any{base, inlineContext()},
		ID:         id,
		Types:      []string{"VerifiableCredential", "UniversityDegreeCredential"},
		Issuer:     issuer,
		ValidFrom:  issued,
		ValidUntil: until,
		Subject:    []vc.Subject{{ID: holder, CustomFields: claims(in)}},
	}
}

func vcOpts() []vc.CredentialOpt {
	return []vc.CredentialOpt{vc.WithResolver(resolver)}
}

func vpOpts(more ...vp.PresentationOpt) []vp.PresentationOpt {
	return append([]vp.PresentationOpt{vp.WithResolver(resolver)}, more...)
}

func serialized(s interface{ Serialize() (any, error) }) []byte {
	v := must(s.Serialize())
	if str, ok := v.(string); ok {
		return []byte(str)
	}
	return must(json.Marshal(v))
}

var selective = []string{"credentialSubject.name", "credentialSubject.gpa", "credentialSubject.address.city",
	"credentialSubject.transcript[0]", "credentialSubject.raw"}

// keepDisclosures returns the disclosures whose decoded JSON holds one of the markers.
func keepDisclosures(token string, markers ...string) []string {
	var out []string
	for _, d := range strings.Split(token, "~")[1:] {
		if d == "" || strings.Count(d, ".") == 2 {
			continue
		}
		raw := must(base64.RawURLEncoding.DecodeString(d))
		for _, m := range markers {
			if bytes.Contains(raw, []byte(m)) {
				out = append(out, d)
				break
			}
		}
	}
	return out
}

func presentSD(token string) []byte {
	c := must(vc.ParseJOSECredential(token, vcOpts()...))
	return serialized(must(c.Present(keepDisclosures(token, `"name"`, `"city"`, `"gpa"`, `"raw"`))))
}

func deriveSD(base []byte, extra ...string) []byte {
	c := must(vc.ParseECDSASDCredential(base, vcOpts()...))
	d := must(c.Derive(append([]string{"/credentialSubject/name", "/credentialSubject/gpa", "/credentialSubject/address/city",
		"/credentialSubject/transcript/0", "/credentialSubject/raw", "/credentialSubject/symbols"}, extra...)))
	return serialized(d)
}

func dcPresent(token string) []byte {
	c := must(dc.Parse(token))
	s := must(jws.PrivateKeySigner(p256(holP256)))
	out := must(c.Present(context.Background(), dc.PresentRequest{
		Reveal: []sdjwt.Path{{"name"}, {"address", "city"}, {"transcript", 0}, {"raw"}},
		KeyBinding: &dc.KeyBinding{Signer: s, Audience: domain, Nonce: challenge, IssuedAt: kbTime},
	}))
	return []byte(out.Serialize())
}

// ---- produce ----

func produce(in, out string) {
	check(os.MkdirAll(out, 0o755))
	w := func(name string, b []byte) { check(os.WriteFile(filepath.Join(out, name), b, 0o644)) }
	wj := func(name string, v any) { w(name, must(json.MarshalIndent(v, "", "  "))) }
	hashes := map[string]string{}
	hash := func(name string, h interface{ Hash() (string, error) }) { hashes[name] = must(h.Hash()) }

	jsonVC := func(file, id, issuer, holder string, p signer.SignerProvider) *vc.JSONCredential {
		c := must(vc.NewJSONCredential(contents(in, typeV2, id, issuer, holder), vcOpts()...))
		check(c.AddProofByProvider(p, vcOpts()...))
		w(file, serialized(c))
		hash(file, c)
		return c
	}
	rdfc := jsonVC("vc-rdfc.json", "urn:uuid:vc-rdfc", didIssP256, didHolP256, p256Signer(issP256))
	secp := jsonVC("vc-k1.json", "urn:uuid:vc-k1", didIssK1, didHolK1, k1Signer(issK1))
	// Issuer names one DID, the key is another's: Go accepts it (known bug), Java must refuse.
	wrong := must(vc.NewJSONCredential(contents(in, typeV2, "urn:uuid:vc-wrong-signer", didIssK1, didHolP256), vcOpts()...))
	check(wrong.AddCustomProof(customProof(wrong, didIssP256+"#key-1", p256Signer(issP256))))
	w("vc-wrong-signer.json", serialized(wrong))

	sd := must(vc.NewECDSASDCredential(contents(in, typeV2, "urn:uuid:vc-sd", didIssP256, didHolP256), vcOpts()...))
	check(sd.AddProofByProvider(p256Signer(issP256), []string{"/issuer", "/validFrom", "/validUntil"}, vcOpts()...))
	w("sd-base.json", serialized(sd))
	w("sd-derived.json", deriveSD(serialized(sd)))
	// Disclosing an @json value with array nulls or escapes breaks the derived proof in Go itself.
	w("sd-derived-edge.json", deriveSD(serialized(sd), "/credentialSubject/rawEdge"))

	for _, k := range []struct {
		alg, iss, hol, issKey, holKey string
		signer                        func(string) signer.SignerProvider
	}{
		{"es256", didIssP256, didHolP256, issP256, holP256, p256Signer},
		{"es256k", didIssK1, didHolK1, issK1, holK1, k1Signer},
	} {
		jc := must(vc.NewJWTCredential(contents(in, typeV1, "urn:uuid:vc11-"+k.alg, k.iss, k.hol), vcOpts()...))
		check(jc.AddProofByProvider(k.signer(k.issKey), vcOpts()...))
		w("vc11-"+k.alg+".jwt", serialized(jc))
		hash("vc11-"+k.alg+".jwt", jc)

		jo := must(vc.NewJOSECredential(contents(in, typeV2, "urn:uuid:vcjwt-"+k.alg, k.iss, k.hol), vcOpts()...))
		check(jo.AddProofByProvider(k.signer(k.issKey), vcOpts()...))
		w("vcjwt-"+k.alg+".jwt", serialized(jo))
		hash("vcjwt-"+k.alg+".jwt", jo)

		jp := must(vp.NewJWTPresentation(vp.PresentationContents{
			Context: []any{typeV1}, ID: "urn:uuid:vp-" + k.alg, Types: []string{"VerifiablePresentation"},
			Holder: k.hol, ValidFrom: issued, ValidUntil: until, VerifiableCredentials: []vc.Credential{jc},
		}, vpOpts(vp.WithChallenge(challenge), vp.WithDomain(domain))...))
		check(jp.AddProofByProvider(k.signer(k.holKey), vpOpts()...))
		w("vp-"+k.alg+".jwt", serialized(jp))

		op := must(vp.NewJOSEPresentation(vp.PresentationContents{
			ID: "urn:uuid:vpjwt-" + k.alg, Types: []string{"VerifiablePresentation"},
			Holder: k.hol, VerifiableCredentials: []vc.Credential{jo},
		}, vpOpts(vp.WithChallenge(challenge), vp.WithDomain(domain))...))
		check(op.AddProofByProvider(k.signer(k.holKey), vpOpts()...))
		w("vpjwt-"+k.alg+".jwt", serialized(op))
		hash("vpjwt-"+k.alg+".jwt", op)
	}

	jsd := must(vc.NewJOSECredential(contents(in, typeV2, "urn:uuid:vcsd", didIssP256, didHolP256),
		append(vcOpts(), vc.WithSDSelectivePaths(selective))...))
	check(jsd.AddProofByProvider(p256Signer(issP256), vcOpts()...))
	w("vcsd.jwt", serialized(jsd))
	w("vcsd-presented.jwt", presentSD(string(serialized(jsd))))
	hash("vcsd.jwt", jsd)

	for _, k := range []struct {
		file, hol string
		emb       vc.Credential
		signer    signer.SignerProvider
	}{
		{"vp-ld.json", didHolP256, rdfc, p256Signer(holP256)},
		{"vp-ld-k1.json", didHolK1, secp, k1Signer(holK1)},
	} {
		p := must(vp.NewJSONPresentation(vp.PresentationContents{
			Context: []any{typeV2}, ID: "urn:uuid:" + k.file, Types: []string{"VerifiablePresentation"},
			Holder: k.hol, VerifiableCredentials: []vc.Credential{k.emb},
		}, vpOpts()...))
		check(p.AddProofByProvider(k.signer, vpOpts(vp.WithChallenge(challenge), vp.WithDomain(domain))...))
		w(k.file, serialized(p))
	}

	// SD-JWT VC + status list.
	list := must(statuslist.New(64, 2))
	check(list.Set(7, 1))
	ctx := context.Background()
	issuerKey := issuerkey.SigningKey{Signer: must(jws.PrivateKeySigner(p256(issP256))), Public: &p256(issP256).PublicKey, KID: "key-1"}
	w("status-list.jwt", []byte(must(list.IssueToken(ctx, statuslist.TokenClaims{Sub: statusURI, IssuedAt: issued, TTL: time.Hour}, issuerKey))))
	for _, d := range []struct {
		file string
		idx  int
	}{{"dc", 5}, {"dc-revoked", 7}} {
		body := claims(in)
		body["sub"] = didHolP256
		cred := must(dc.Issue(ctx, dc.IssueRequest{
			Issuer: "https://issuer.example", VCT: "urn:vct:degree", IssuedAt: issued, Expiry: until,
			HolderKey: &p256(holP256).PublicKey, Status: &statuslist.Ref{URI: statusURI, Index: d.idx}, Claims: body,
			Disclose: []sdjwt.Path{{"name"}, {"gpa"}, {"address", "city"}, {"transcript", 0}, {"raw"}}, MinDigests: 2,
		}, issuerKey))
		w(d.file+"-issued.sdjwt", []byte(cred.Serialize()))
		w(d.file+"-presented.sdjwt", dcPresent(cred.Serialize()))
		hashes[d.file+"-issued.sdjwt"] = must(cred.Hash())
	}

	// DIDComm: sender private key + recipient public key.
	shared := must(didcomm.GetFromKeys(k1PubHex(dcRecv), dcSend))
	w("didcomm.jwe", []byte(didcomm.Encrypt(shared, claims(in)["name"].(string))))

	// DID v2 document hash.
	extra := must(did.NewP256MultikeyVM("did:nda:0xabc", "#key-2", &p256(holP256).PublicKey))
	doc := did.GenerateDIDDocument("0x"+k1PubHex(issK1), "did:nda:0xabc", "deadbeef", didIssK1, did.DIDTypeItem,
		claims(in), did.NewSpec(extra, did.PurposeAssertionMethod))
	wj("diddoc.json", doc)
	hashes["diddoc.json"] = must(doc.Hash())

	// vcanchor over the credential hashes above plus one more, five leaves.
	var leaves []string
	for _, f := range []string{"vc-rdfc.json", "vc-k1.json", "vc11-es256.jwt", "vc11-es256k.jwt", "vcjwt-es256.jwt"} {
		leaves = append(leaves, hashes[f])
	}
	batch := must(vcanchor.BuildBatch(vcanchor.BatchInput{IssuerDID: didIssP256, ExternalTreeID: "tree-1", VCHashes: leaves}))
	var receipts []*vcanchor.Receipt
	for _, l := range leaves {
		receipts = append(receipts, must(batch.Receipt(l, "0xfeed")))
	}
	wj("anchor.json", map[string]any{"vcHashes": leaves, "batch": batch, "receipts": receipts})
	wj("hashes.json", hashes)
}

// customProof signs the document with the given verification method through the external-signer flow.
func customProof(c *vc.JSONCredential, vmURL string, p signer.SignerProvider) *dtoProof {
	return signCustom(c, vmURL, p)
}

// ---- verify ----

var failures int

func report(name string, err error) {
	if err != nil {
		failures++
		fmt.Printf("FAIL %s: %v\n", name, err)
		return
	}
	fmt.Printf("PASS %s\n", name)
}

// guard turns a panic into an error so one broken case does not hide the others.
func guard(f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	return f()
}

func accept(name string, f func() error) { report(name, guard(f)) }

func refuse(name string, f func() error) {
	err := guard(f)
	if err == nil {
		report(name, fmt.Errorf("accepted, must be refused"))
		return
	}
	report(name, nil)
}

// tamper replaces old with new in the text, or else inside the first base64url segment holding it.
func tamper(b []byte, old, new string) []byte {
	s := string(b)
	if strings.Contains(s, old) {
		return []byte(strings.Replace(s, old, new, 1))
	}
	tildes := strings.Split(s, "~")
	for i, t := range tildes {
		dots := strings.Split(t, ".")
		for j, seg := range dots {
			raw, err := base64.RawURLEncoding.DecodeString(seg)
			if err == nil && bytes.Contains(raw, []byte(old)) {
				dots[j] = base64.RawURLEncoding.EncodeToString(bytes.Replace(raw, []byte(old), []byte(new), 1))
				tildes[i] = strings.Join(dots, ".")
				return []byte(strings.Join(tildes, "~"))
			}
		}
	}
	panic("tamper target not found: " + old)
}

func verifyVC(raw []byte) error {
	opts := append(vcOpts(), vc.WithVerifyProof(), vc.WithCheckExpiration())
	c, err := vc.ParseCredential(raw, opts...)
	if err != nil {
		return err
	}
	return c.Verify(opts...)
}

func verifyVP(raw []byte, ch, dom string) error {
	opts := vpOpts(vp.WithVerifyProof(), vp.WithVCValidation(vc.WithVerifyProof()), vp.WithCheckExpiration(),
		vp.WithExpectedChallenge(ch), vp.WithExpectedDomain(dom))
	p, err := vp.ParsePresentation(raw, opts...)
	if err != nil {
		return err
	}
	return p.Verify(opts...)
}

type keys struct{}

func (keys) Keys(context.Context, string) ([]issuerkey.PublicKey, error) {
	return []issuerkey.PublicKey{{KID: "key-1", Public: &p256(issP256).PublicKey}}, nil
}

type transport []byte

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/statuslist+jwt"}},
		Body: io.NopCloser(bytes.NewReader(t)), Request: r}, nil
}

func verifyDC(token, statusToken []byte, mode dc.KeyBindingMode, nonce string) (*dc.Result, error) {
	checker, err := statuslist.NewChecker(statuslist.Config{Issuers: keys{}, HTTPClient: &http.Client{Transport: transport(statusToken)}})
	if err != nil {
		return nil, err
	}
	c, err := dc.Parse(string(token))
	if err != nil {
		return nil, err
	}
	opts := []dc.VerifyOption{dc.WithStatus(checker), dc.WithKeyBinding(mode), dc.WithNow(kbTime.Add(time.Minute))}
	if mode != dc.KeyBindingNotRequired {
		opts = append(opts, dc.WithAudience(domain), dc.WithNonce(nonce))
	}
	return c.Verify(context.Background(), keys{}, opts...)
}

func jsonEqual(a, b []byte, drop ...string) error {
	var x, y map[string]any
	check(json.Unmarshal(a, &x))
	check(json.Unmarshal(b, &y))
	for _, d := range drop {
		delete(x, d)
		delete(y, d)
	}
	if !reflect.DeepEqual(x, y) {
		return fmt.Errorf("differ:\n%s\n%s", must(json.Marshal(x)), must(json.Marshal(y)))
	}
	return nil
}

func verify(in, dir string) {
	r := func(name string) []byte { return must(os.ReadFile(filepath.Join(dir, name))) }
	var hashes map[string]string
	check(json.Unmarshal(r("hashes.json"), &hashes))
	hashOf := func(file string, got string, err error) error {
		if err != nil {
			return err
		}
		if got != hashes[file] {
			return fmt.Errorf("hash %s, producer %s", got, hashes[file])
		}
		return nil
	}

	vcCases := []struct {
		file    string
		tampers [][2]string
	}{
		{"vc-rdfc.json", [][2]string{{"Hà Nội", "Hà Nam"}, {`3.75`, `3.76`}, {`intact`, `broken`}}},
		{"vc-k1.json", [][2]string{{"Hà Nội", "Hà Nam"}, {`3.75`, `3.76`}, {`intact`, `broken`}}},
		{"sd-base.json", [][2]string{{"Hà Nội", "Hà Nam"}}},
		{"sd-derived.json", [][2]string{{"Hà Nội", "Hà Nam"}, {`3.75`, `3.76`}, {`intact`, `broken`}}},
		{"vc11-es256.jwt", [][2]string{{"Hà Nội", "Hà Nam"}, {`3.75`, `3.76`}}},
		{"vc11-es256k.jwt", [][2]string{{"Hà Nội", "Hà Nam"}}},
		{"vcjwt-es256.jwt", [][2]string{{"Hà Nội", "Hà Nam"}, {`3.75`, `3.76`}}},
		{"vcjwt-es256k.jwt", [][2]string{{"Hà Nội", "Hà Nam"}}},
		{"vcsd.jwt", [][2]string{{"Hà Nội", "Hà Nam"}, {"urn:uuid:vcsd", "urn:uuid:vcsx"}}},
		{"vcsd-presented.jwt", [][2]string{{"Hà Nội", "Hà Nam"}}},
	}
	for _, c := range vcCases {
		raw := r(c.file)
		// sd-base: Go and Java both treat a base proof as holder input, verified through Derive.
		if c.file != "sd-base.json" {
			accept(c.file+" verify", func() error { return verifyVC(raw) })
			for _, t := range c.tampers {
				refuse(c.file+" tampered "+t[0], func() error { return verifyVC(tamper(raw, t[0], t[1])) })
			}
		}
		if _, ok := hashes[c.file]; ok {
			accept(c.file+" hash", func() error {
				p := must(vc.ParseCredential(raw, vcOpts()...))
				h, err := p.Hash()
				return hashOf(c.file, h, err)
			})
		}
	}
	accept("sd-base.json derive+verify", func() error { return verifyVC(deriveSD(r("sd-base.json"))) })
	accept("sd-base.json derived document equals producer's", func() error {
		return jsonEqual(deriveSD(r("sd-base.json")), r("sd-derived.json"), "proof")
	})
	refuse("sd-base.json tampered derive+verify", func() error {
		return verifyVC(deriveSD(tamper(r("sd-base.json"), "Hà Nội", "Hà Nam")))
	})
	accept("vcsd.jwt present+verify", func() error { return verifyVC(presentSD(string(r("vcsd.jwt")))) })

	for _, f := range []string{"vp-ld.json", "vp-ld-k1.json", "vp-es256.jwt", "vp-es256k.jwt", "vpjwt-es256.jwt", "vpjwt-es256k.jwt"} {
		raw := r(f)
		accept(f+" verify", func() error { return verifyVP(raw, challenge, domain) })
		refuse(f+" wrong challenge", func() error { return verifyVP(raw, "other", domain) })
		refuse(f+" wrong domain", func() error { return verifyVP(raw, challenge, "https://other.example") })
		id := "urn:uuid:vp"
		refuse(f+" tampered id", func() error { return verifyVP(tamper(raw, id, "urn:uuid:vq"), challenge, domain) })
		if strings.HasSuffix(f, ".json") {
			refuse(f+" tampered embedded VC", func() error { return verifyVP(tamper(raw, "Hà Nội", "Hà Nam"), challenge, domain) })
		}
		if _, ok := hashes[f]; ok {
			accept(f+" hash", func() error {
				p := must(vp.ParseJOSEPresentation(string(raw), vpOpts()...))
				h, err := p.Hash()
				return hashOf(f, h, err)
			})
		}
	}

	status := r("status-list.jwt")
	accept("dc-issued verify", func() error { _, err := verifyDC(r("dc-issued.sdjwt"), status, dc.KeyBindingNotRequired, ""); return err })
	accept("dc-presented verify (KB + status)", func() error {
		res, err := verifyDC(r("dc-presented.sdjwt"), status, dc.KeyBindingRequired, challenge)
		if err != nil {
			return err
		}
		got := must(json.Marshal(res.Claims))
		want := claims(in)
		var have map[string]any
		check(json.Unmarshal(got, &have))
		if !res.KeyBound || !reflect.DeepEqual(have["raw"], want["raw"]) || have["name"] != want["name"] || have["gpa"] != nil {
			return fmt.Errorf("claims: keyBound=%v %s", res.KeyBound, got)
		}
		return nil
	})
	accept("dc present(issued)+verify", func() error {
		_, err := verifyDC(dcPresent(string(r("dc-issued.sdjwt"))), status, dc.KeyBindingRequired, challenge)
		return err
	})
	accept("dc hash", func() error {
		h, err := must(dc.Parse(string(r("dc-presented.sdjwt")))).Hash()
		return hashOf("dc-issued.sdjwt", h, err)
	})
	for _, t := range [][2]string{{"Hà Nội", "Hà Nam"}, {"urn:vct:degree", "urn:vct:degreX"}, {challenge, "challenge-124"}} {
		refuse("dc-presented tampered "+t[0], func() error {
			_, err := verifyDC(tamper(r("dc-presented.sdjwt"), t[0], t[1]), status, dc.KeyBindingRequired, challenge)
			return err
		})
	}
	refuse("dc-presented wrong nonce", func() error { _, err := verifyDC(r("dc-presented.sdjwt"), status, dc.KeyBindingRequired, "x"); return err })
	refuse("dc-presented dropped disclosure", func() error {
		p := strings.Split(string(r("dc-presented.sdjwt")), "~")
		_, err := verifyDC([]byte(strings.Join(append(p[:1], p[2:]...), "~")), status, dc.KeyBindingRequired, challenge)
		return err
	})
	refuse("dc-revoked status", func() error { _, err := verifyDC(r("dc-revoked-presented.sdjwt"), status, dc.KeyBindingRequired, challenge); return err })
	refuse("status list tampered", func() error {
		_, err := verifyDC(r("dc-presented.sdjwt"), tamper(status, statusURI, statusURI+"x"), dc.KeyBindingRequired, challenge)
		return err
	})

	decrypt := func(jwe []byte) error {
		shared := must(didcomm.GetFromKeys(k1PubHex(dcSend), dcRecv))
		got, err := didcomm.DecryptJWE(string(jwe), shared)
		if err == nil && got != claims(in)["name"] {
			return fmt.Errorf("plaintext %q", got)
		}
		return err
	}
	accept("didcomm decrypt", func() error { return decrypt(r("didcomm.jwe")) })
	refuse("didcomm tampered", func() error {
		var m map[string]string
		check(json.Unmarshal(r("didcomm.jwe"), &m))
		c := []byte(m["ciphertext"])
		c[0] = map[bool]byte{true: 'B', false: 'A'}[c[0] == 'A']
		m["ciphertext"] = string(c)
		return decrypt(must(json.Marshal(m)))
	})

	docHash := func(raw []byte) error {
		var d did.DIDDocument
		check(json.Unmarshal(raw, &d))
		h, err := d.Hash()
		return hashOf("diddoc.json", h, err)
	}
	accept("diddoc hash", func() error { return docHash(r("diddoc.json")) })
	refuse("diddoc tampered", func() error { return docHash(tamper(r("diddoc.json"), "Hà Nội", "Hà Nam")) })

	var a struct {
		VCHashes []string           `json:"vcHashes"`
		Batch    vcanchor.Batch     `json:"batch"`
		Receipts []vcanchor.Receipt `json:"receipts"`
	}
	check(json.Unmarshal(r("anchor.json"), &a))
	accept("anchor batch and receipts", func() error {
		b := must(vcanchor.BuildBatch(vcanchor.BatchInput{IssuerDID: didIssP256, ExternalTreeID: "tree-1", VCHashes: a.VCHashes}))
		if b.Root != a.Batch.Root || b.LeavesDigest != a.Batch.LeavesDigest || b.LeafCount != a.Batch.LeafCount || b.HashScheme != a.Batch.HashScheme {
			return fmt.Errorf("batch differs: %+v vs %+v", b, a.Batch)
		}
		for i, rc := range a.Receipts {
			mine := must(b.Receipt(a.VCHashes[i], "0xfeed"))
			if !reflect.DeepEqual(*mine, rc) {
				return fmt.Errorf("receipt %d differs", i)
			}
			ok, err := vcanchor.VerifyReceiptLocal(rc, b.Root, b.LeafCount)
			if err != nil || !ok {
				return fmt.Errorf("receipt %d: %v %v", i, ok, err)
			}
		}
		return nil
	})
	refuse("anchor tampered receipt", func() error {
		rc := a.Receipts[1]
		sum := sha256.Sum256([]byte("other"))
		rc.VCHash = "0x" + hex.EncodeToString(sum[:])
		ok, err := vcanchor.VerifyReceiptLocal(rc, a.Batch.Root, a.Batch.LeafCount)
		if err == nil && !ok {
			return fmt.Errorf("refused")
		}
		return err
	})

	edge := guard(func() error { return verifyVC(r("sd-derived-edge.json")) })
	fmt.Printf("INFO sd-derived-edge (Go cannot verify its own; accepts Java's): err=%v\n", edge)

	err := guard(func() error { return verifyVC(r("vc-wrong-signer.json")) })
	fmt.Printf("INFO vc-wrong-signer (known Go bug, accepted by Go): err=%v\n", err)
	fmt.Printf("failures: %d\n", failures)
}

func main() {
	switch os.Args[1] {
	case "produce":
		produce(os.Args[2], os.Args[3])
	case "verify":
		verify(os.Args[2], os.Args[3])
		if failures > 0 {
			os.Exit(1)
		}
	case "dids":
		check(os.WriteFile(os.Args[2], must(json.MarshalIndent(documents(), "", "  ")), 0o644))
	}
}
