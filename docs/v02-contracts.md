# v0.2 API contracts
POST /api/v1/telemetry/events: {tenantId,eventType,timestamp,principalId,resourceId,attributes:{claimId,apiCallCount,failedLogins,unusualRegion,permissionChange}} -> canonical event + eventId
GET /api/v1/telemetry/events?tenantId=...
POST /api/v1/incidents/correlate: {tenantId,transactionId,decision:{action}} -> incident with linkedEvents, cloudThreat and correlationBasis
GET /api/v1/incidents/{id}; GET /api/v1/incidents/{id}/timeline
GET /api/v1/explanations/{id} -> score, featureContributions, modelId and text
POST /api/v1/counterfactuals/{id}/simulate: {removeSignal,authorized:true} -> before,after,simulationOnly
POST /api/v1/evidence/{incidentId}/bundles -> demo signed bundle
GET /api/v1/evidence/{bundleId}; POST /api/v1/evidence/{bundleId}/verify -> {valid,mode}
All v0.2 endpoints are unauthenticated and for localhost synthetic testing only.
