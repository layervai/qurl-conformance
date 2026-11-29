package conformance

import (
	"embed"
	"fmt"
	"strings"
)

//go:embed vectors/*.json
var vectorsFS embed.FS

const (
	conformanceVectorsName      = "vectors/qv2_conformance_vectors.json"
	issuerSignatureName         = "vectors/issuer_signature_vectors.json"
	relayKnockName              = "vectors/relay_knock_golden.json"
	agentRegistrationName       = "vectors/agent_registration_golden.json"
	agentAssignmentName         = "vectors/agent_assignment_golden.json"
	agentKnockApplicationName   = "vectors/agent_knock_application_vectors.json"
	agentSessionControlName     = "vectors/agent_session_control_vectors.json"
	agentAPIKeyIDName           = "vectors/agent_api_key_id_vectors.json"
	assignmentTicketName        = "vectors/assignment_ticket_v1_vectors.json"
	connectorResourceLSTV1Name  = "vectors/connector_resource_lst_v1_vectors.json"
	connectorHubLSTCookieName   = "vectors/connector_hub_lst_cookie_v1_vectors.json"
	agentCredentialRecoveryName = "vectors/agent_credential_recovery_v1_vectors.json"
	cridV1Name                  = "vectors/crid_v1_vectors.json"
	cridLinkKnockV1Name         = "vectors/crid_link_knock_v1_vectors.json"
	targetPathV1Name            = "vectors/target_path_v1_vectors.json"
	shortLinkV1Name             = "vectors/short_link_v1_vectors.json"
	privateUploadV1Name         = "vectors/private_upload_v1_vectors.json"
)

func mustReadVector(name string) []byte {
	b, err := vectorsFS.ReadFile(name)
	if err != nil {
		panic(fmt.Sprintf("conformance: embedded %s missing: %v", name, err))
	}
	return b
}

// QV2Vectors returns the raw bytes of the embedded qURL v2 conformance vectors
// (qv2_conformance_vectors.json). The bytes are the canonical wire-truth; a
// consumer that prefers to drive its own strict parser can feed these directly.
func QV2Vectors() []byte {
	return mustReadVector(conformanceVectorsName)
}

// IssuerSignatureVectors returns the raw bytes of the embedded issuer-signature
// golden vectors (issuer_signature_vectors.json), which the signature class
// composes by reference.
func IssuerSignatureVectors() []byte {
	return mustReadVector(issuerSignatureName)
}

// RelayKnockVectors returns the raw bytes of the embedded relay/NHP-handshake
// golden packets (relay_knock_golden.json). The bytes are the canonical
// wire-truth; a consumer that prefers to drive its own strict parser can feed
// these directly.
func RelayKnockVectors() []byte {
	return mustReadVector(relayKnockName)
}

// AgentRegistrationVectors returns the raw bytes of the embedded NHP
// agent-registration golden packets (agent_registration_golden.json): the OTP/REG
// requests and the RAK replies. The bytes are the canonical wire-truth; a consumer
// that prefers to drive its own strict parser can feed these directly.
func AgentRegistrationVectors() []byte {
	return mustReadVector(agentRegistrationName)
}

// AgentAssignmentVectors returns the raw bytes of the deterministic NHP LST/LRT
// assignment and registration-completion packets plus the account-only OTP
// request contract.
func AgentAssignmentVectors() []byte {
	return mustReadVector(agentAssignmentName)
}

// AgentKnockApplicationVectors returns the raw bytes of the registered-agent
// knock application-body vectors. Unlike RelayKnockVectors, this artifact starts
// after Noise decryption and contains no packet bytes.
func AgentKnockApplicationVectors() []byte {
	return mustReadVector(agentKnockApplicationName)
}

// AgentSessionControlVectors returns the deterministic native-UDP overload
// re-knock and exact-session retirement packet artifact.
func AgentSessionControlVectors() []byte {
	return mustReadVector(agentSessionControlName)
}

// AgentAPIKeyIDVectors returns the raw bytes of the control-plane API-key ID
// producer and consumer vectors used by agent registration.
func AgentAPIKeyIDVectors() []byte {
	return mustReadVector(agentAPIKeyIDName)
}

// AssignmentTicketVectors returns the raw bytes of the standalone qat1
// cryptographic and fence artifact.
func AssignmentTicketVectors() []byte {
	return mustReadVector(assignmentTicketName)
}

// ConnectorResourceLSTV1Vectors returns the exact registered-agent NHP_LST and
// NHP_LRT application bodies for resolving one Connector resource.
func ConnectorResourceLSTV1Vectors() []byte {
	return mustReadVector(connectorResourceLSTV1Name)
}

// ConnectorHubLSTCookieVectors returns the Hub assignment return-routability
// challenge and proof contract.
func ConnectorHubLSTCookieVectors() []byte {
	return mustReadVector(connectorHubLSTCookieName)
}

// AgentCredentialRecoveryVectors returns the SDK-facing UDP-only same-agent
// device-credential recovery contract: the public Hub and assigned-cell
// bodies, rejects, closed errors, and grant/flow mutations.
func AgentCredentialRecoveryVectors() []byte {
	return mustReadVector(agentCredentialRecoveryName)
}

// CRIDV1Vectors returns the raw bytes of the CRID v1 derivation and
// validation vectors shared by every producer and consumer of the
// cryptographic resource identifier.
func CRIDV1Vectors() []byte {
	return mustReadVector(cridV1Name)
}

// CRIDLinkKnockV1Vectors returns the raw bytes of the CRID link knock
// vectors: the client contract for asking the server for a qURL link by CRID
// and for checking the link that comes back.
func CRIDLinkKnockV1Vectors() []byte {
	return mustReadVector(cridLinkKnockV1Name)
}

// TargetPathV1Vectors returns the raw bytes of the canonical target_path
// request contract shared by the service and SDKs.
func TargetPathV1Vectors() []byte {
	return mustReadVector(targetPathV1Name)
}

// PrivateUploadV1Vectors returns the private upload and refresh application-
// signing contract and its byte-exact golden requests.
func PrivateUploadV1Vectors() []byte {
	return mustReadVector(privateUploadV1Name)
}

// Open returns the raw bytes of an embedded vectors file by its base name (for
// example "qv2_conformance_vectors.json" or "issuer_signature_vectors.json"), or
// by its full "vectors/..." path. It returns an error for any other name.
func Open(name string) ([]byte, error) {
	base := strings.TrimPrefix(name, "vectors/")
	if base == "" || strings.Contains(base, "/") {
		return nil, fmt.Errorf("conformance: unknown embedded file %q", name)
	}
	b, err := vectorsFS.ReadFile("vectors/" + base)
	if err != nil {
		return nil, fmt.Errorf("conformance: unknown embedded file %q", name)
	}
	return b, nil
}

// ConformanceVectors strictly parses the embedded qURL v2 conformance artifact
// into a typed document, returning an error if it is malformed or is not the
// expected artifact.
func ConformanceVectors() (*ConformanceFile, error) {
	return ParseConformanceFile(QV2Vectors())
}

// SignatureVectors strictly parses the embedded issuer-signature vector file into
// a typed document, returning an error if it is malformed.
func SignatureVectors() (*VectorFile, error) {
	return ParseVectorFile(IssuerSignatureVectors())
}

// RelayKnockGolden strictly parses the embedded relay/NHP-handshake golden
// artifact into a typed document, returning an error if it is malformed or is not
// the expected artifact.
func RelayKnockGolden() (*RelayKnockFile, error) {
	return ParseRelayKnockFile(RelayKnockVectors())
}

// AgentRegistrationGolden strictly parses the embedded NHP agent-registration
// golden artifact into a typed document, returning an error if it is malformed or
// is not the expected artifact.
func AgentRegistrationGolden() (*AgentRegistrationFile, error) {
	return ParseAgentRegistrationFile(AgentRegistrationVectors())
}

// AgentAssignmentGolden strictly parses the embedded deterministic NHP LST/LRT
// assignment and registration-completion artifact plus account-only OTP.
func AgentAssignmentGolden() (*AgentAssignmentFile, error) {
	return ParseAgentAssignmentFile(AgentAssignmentVectors())
}

// AgentKnockApplication strictly parses the embedded registered-agent knock
// application-body artifact into a typed document.
func AgentKnockApplication() (*AgentKnockApplicationFile, error) {
	return ParseAgentKnockApplicationFile(AgentKnockApplicationVectors())
}

// AgentSessionControl strictly parses the native-UDP overload re-knock and
// exact-session retirement packet artifact.
func AgentSessionControl() (*AgentSessionControlFile, error) {
	return ParseAgentSessionControlFile(AgentSessionControlVectors())
}

// AgentAPIKeyIDs strictly parses the embedded agent API-key ID artifact.
func AgentAPIKeyIDs() (*AgentAPIKeyIDFile, error) {
	return ParseAgentAPIKeyIDFile(AgentAPIKeyIDVectors())
}

// AssignmentTicket strictly parses the embedded standalone qat1 artifact.
func AssignmentTicket() (*AssignmentTicketFile, error) {
	return ParseAssignmentTicketFile(AssignmentTicketVectors())
}

// ConnectorResourceLSTV1 strictly parses the registered-agent Connector
// resource-discovery application contract.
func ConnectorResourceLSTV1() (*ConnectorResourceLSTV1File, error) {
	return ParseConnectorResourceLSTV1File(ConnectorResourceLSTV1Vectors())
}

// ConnectorHubLSTCookie strictly parses the Hub assignment
// return-routability challenge artifact.
func ConnectorHubLSTCookie() (*ConnectorHubLSTCookieFile, error) {
	return ParseConnectorHubLSTCookieFile(ConnectorHubLSTCookieVectors())
}

// AgentCredentialRecovery strictly parses the SDK-facing UDP-only same-agent
// device-credential recovery artifact.
func AgentCredentialRecovery() (*AgentCredentialRecoveryFile, error) {
	return ParseAgentCredentialRecoveryFile(AgentCredentialRecoveryVectors())
}

// CRIDV1 strictly parses the embedded CRID v1 derivation and validation
// artifact.
func CRIDV1() (*CRIDV1File, error) {
	return ParseCRIDV1File(CRIDV1Vectors())
}

// CRIDLinkKnockV1 strictly parses the embedded CRID link knock artifact and
// re-derives every expectation it declares.
func CRIDLinkKnockV1() (*CRIDLinkKnockV1File, error) {
	return ParseCRIDLinkKnockV1File(CRIDLinkKnockV1Vectors())
}

// TargetPathV1 strictly parses the embedded target_path contract artifact.
func TargetPathV1() (*TargetPathV1File, error) {
	return ParseTargetPathV1File(TargetPathV1Vectors())
}

// PrivateUploadV1 strictly parses and verifies the private upload and refresh
// application-signing artifact.
func PrivateUploadV1() (*PrivateUploadV1File, error) {
	return ParsePrivateUploadV1File(PrivateUploadV1Vectors())
}

// ShortLinkV1Vectors returns short-link v1 (s1.) SHA-256 commitment vectors.
func ShortLinkV1Vectors() []byte {
	return mustReadVector(shortLinkV1Name)
}

// ShortLinkV1 strictly parses and verifies the short-link commitment artifact.
func ShortLinkV1() (*ShortLinkV1File, error) {
	return ParseShortLinkV1File(ShortLinkV1Vectors())
}
