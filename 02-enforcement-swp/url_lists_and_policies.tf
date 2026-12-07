# Reusable URL Lists & Secure Web Proxy Gateway Security Policy Rules
#
# Environment-Tiered Egress Posture (`var.egress_posture`):
#   - "prod_allowlist" (Default — Production): Default-deny egress with explicit
#     allowlists (`approved-external-ai-mcp` + `approved-prod-egress-domains`).
#     Every new external service—including newly launched LLM APIs and remote
#     MCP servers—is blocked at Priority 1000 unless explicitly approved via PR.
#   - "dev_denylist" (Discovery / Development Guardrail): Blocks the curated
#     Shadow AI catalog while permitting general HTTPS egress (with SNI logging)
#     to preserve developer velocity in non-production environments.

resource "google_network_security_url_lists" "approved_external_ai" {
  name        = "approved-external-ai-mcp"
  project     = var.project_id
  location    = var.region
  description = "External AI/MCP partner domains formally vetted and approved by Security."
  values      = var.approved_external_ai_domains

  depends_on = [google_project_service.enforcement_apis]
}

resource "google_network_security_url_lists" "approved_prod_egress" {
  count       = var.egress_posture == "prod_allowlist" && length(var.approved_prod_egress_domains) > 0 ? 1 : 0
  name        = "approved-prod-egress-domains"
  project     = var.project_id
  location    = var.region
  description = "Explicitly approved non-AI external services permitted in production default-deny mode."
  values      = var.approved_prod_egress_domains

  depends_on = [google_project_service.enforcement_apis]
}

resource "google_network_security_url_lists" "blocked_shadow_ai" {
  name        = "blocked-shadow-ai-domains"
  project     = var.project_id
  location    = var.region
  description = "Known external LLM APIs, consumer AI Studio, and model hubs (dev guardrail & prod telemetry tagging)."
  values      = var.blocked_shadow_ai_domains

  depends_on = [google_project_service.enforcement_apis]
}

resource "google_network_security_gateway_security_policy" "ai_egress_policy" {
  name        = "ai-egress-governance-policy"
  project     = var.project_id
  location    = var.region
  description = "Layer-7 SNI/Host egress governance policy (${var.egress_posture})."

  depends_on = [google_project_service.enforcement_apis]
}

# Priority 100: Explicitly ALLOW approved external partner AI / MCP endpoints
resource "google_network_security_gateway_security_policy_rule" "allow_approved_ai" {
  name                    = "allow-approved-external-ai"
  project                 = var.project_id
  location                = var.region
  gateway_security_policy = google_network_security_gateway_security_policy.ai_egress_policy.name
  enabled                 = true
  priority                = 100
  description             = "Permits explicitly approved external AI/MCP partner endpoints."
  session_matcher         = "inUrlList(host(), '${google_network_security_url_lists.approved_external_ai.id}')"
  basic_profile           = "ALLOW"
}

# Priority 150 (Production): Explicitly ALLOW vetted non-AI external services
resource "google_network_security_gateway_security_policy_rule" "allow_approved_prod_egress" {
  count                   = var.egress_posture == "prod_allowlist" && length(var.approved_prod_egress_domains) > 0 ? 1 : 0
  name                    = "allow-approved-prod-egress"
  project                 = var.project_id
  location                = var.region
  gateway_security_policy = google_network_security_gateway_security_policy.ai_egress_policy.name
  enabled                 = true
  priority                = 150
  description             = "Permits explicitly approved non-AI external services in production allowlist mode."
  session_matcher         = "inUrlList(host(), '${google_network_security_url_lists.approved_prod_egress[0].id}')"
  basic_profile           = "ALLOW"
}

# Priority 200: Known Shadow AI catalog
#   - In dev_denylist: active development guardrail (ALLOW in canary, DENY in enforce).
#   - In prod_allowlist: kept above default-deny strictly for high-signal log attribution
#     (separating known Shadow AI calls from new unlisted service requests).
resource "google_network_security_gateway_security_policy_rule" "govern_shadow_ai" {
  name                    = "deny-shadow-ai-egress"
  project                 = var.project_id
  location                = var.region
  gateway_security_policy = google_network_security_gateway_security_policy.ai_egress_policy.name
  enabled                 = true
  priority                = 200
  description             = "Audits (Phase 2 ALLOW) or blocks (Phase 3 DENY) known Shadow AI catalog domains."
  session_matcher         = "inUrlList(host(), '${google_network_security_url_lists.blocked_shadow_ai.id}')"
  basic_profile           = var.swp_enforcement_mode
}

# Priority 900 (Development / Sandbox ONLY): Permit remaining HTTPS with SNI logging
resource "google_network_security_gateway_security_policy_rule" "allow_general_https" {
  count                   = var.egress_posture == "dev_denylist" ? 1 : 0
  name                    = "allow-general-https"
  project                 = var.project_id
  location                = var.region
  gateway_security_policy = google_network_security_gateway_security_policy.ai_egress_policy.name
  enabled                 = true
  priority                = 900
  description             = "Development guardrail mode only: permits unlisted HTTPS while logging SNI hostnames."
  session_matcher         = "host() != ''"
  basic_profile           = "ALLOW"
}

# Priority 1000 (Production): Explicit Default-Deny catch-all for all unlisted egress
# Set swp_enforcement_mode = "ALLOW" during Phase 2 canary to discover required
# services from SNI logs, then flip to "DENY" for Phase 3 default-deny enforcement.
# (SWP also enforces an implicit default-deny if no rule matches; this explicit
# rule ensures clean canary-to-enforce toggling and named Cloud Logging attribution.)
resource "google_network_security_gateway_security_policy_rule" "default_deny_unlisted_egress" {
  count                   = var.egress_posture == "prod_allowlist" ? 1 : 0
  name                    = "default-deny-unlisted-egress"
  project                 = var.project_id
  location                = var.region
  gateway_security_policy = google_network_security_gateway_security_policy.ai_egress_policy.name
  enabled                 = true
  priority                = 1000
  description             = "Production default-deny: audits (ALLOW) in Phase 2 canary or blocks (DENY) all unlisted outbound hosts."
  session_matcher         = "host() != ''"
  basic_profile           = var.swp_enforcement_mode
}
