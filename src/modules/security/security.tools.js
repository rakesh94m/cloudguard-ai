var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { z } from 'zod';
import { MockCloudService } from '../../services/mock-cloud.service.js';
function Tool(_options) {
    return function (..._args) { };
}
export class SecurityTools {
    cloudService = new MockCloudService();
    async scan(input, _ctx) {
        const [rawFindings, computeInstances, directory] = await Promise.all([
            this.cloudService.getSecurityFindings(),
            this.cloudService.getComputeInstances(),
            this.cloudService.getDirectory(),
        ]);
        const severityWeight = {
            CRITICAL: 4,
            HIGH: 3,
            MEDIUM: 2,
            LOW: 1,
        };
        const minWeight = input?.minSeverity ? severityWeight[input.minSeverity] : 1;
        const findings = rawFindings
            .filter((f) => (severityWeight[f.severity] ?? 0) >= minWeight)
            .map((f) => {
            const findingId = f.findingId ?? f.id ?? 'unknown-finding';
            const instance = computeInstances.find((i) => i.instanceId === f.resourceId);
            const ownerTag = instance?.ownerTag ?? f.ownerTag ?? 'unknown';
            const owner = directory.find((d) => d.ownerTag === ownerTag);
            return {
                findingId,
                resourceId: f.resourceId,
                severity: f.severity,
                title: f.title,
                description: f.description,
                ownerTag,
                ownerName: owner?.fullName ?? 'Unassigned / Unknown',
                remediationAction: f.remediationAction ?? 'Review and restrict public access policy.',
            };
        })
            .sort((a, b) => severityWeight[b.severity] - severityWeight[a.severity]);
        return findings;
    }
}
__decorate([
    Tool({
        name: 'scan_security_posture',
        description: 'Returns cloud security findings ranked by severity level',
        inputSchema: z.object({
            minSeverity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']).optional(),
        }),
    })
], SecurityTools.prototype, "scan", null);
