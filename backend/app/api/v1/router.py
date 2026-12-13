from fastapi import APIRouter
from app.api.v1 import (
    agent_exec,
    agents,
    audit,
    auth,
    browser_shield,
    delegations,
    endpoints,
    gateway,
    health,
    integrations,
    overview,
    permissions,
    policies,
    provenance,
    tools,
    attribution,
    active_defense,
    reports,
    ml_security,
    threats,
    threat_intel,
    compliance,
    analytics,
    incidents,
    llm_proxy,
    security_events,
    simulations,
)

api_router = APIRouter()

api_router.include_router(health.router)
api_router.include_router(overview.router, prefix="/overview")
api_router.include_router(auth.router, prefix="/auth")
api_router.include_router(agents.router, prefix="/agents")
api_router.include_router(tools.router, prefix="/tools")
api_router.include_router(permissions.router, prefix="/permissions")
api_router.include_router(delegations.router, prefix="/delegations")
api_router.include_router(provenance.router, prefix="/provenance")
api_router.include_router(policies.router, prefix="/policies")
api_router.include_router(gateway.router, prefix="/gateway")
api_router.include_router(audit.router, prefix="/audit")
api_router.include_router(agent_exec.router, prefix="/agent-exec")
api_router.include_router(endpoints.router, prefix="/endpoints")
api_router.include_router(browser_shield.router, prefix="/browser-shield")
api_router.include_router(integrations.router, prefix="/integrations")
api_router.include_router(attribution.router)
api_router.include_router(active_defense.router)
api_router.include_router(reports.router)
api_router.include_router(ml_security.router)
api_router.include_router(ml_security.ml_router)
api_router.include_router(threats.router)
api_router.include_router(threat_intel.router)
api_router.include_router(compliance.router)
api_router.include_router(analytics.router)
api_router.include_router(incidents.router)
api_router.include_router(security_events.router)
api_router.include_router(simulations.router)
api_router.include_router(llm_proxy.router)
