var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { z } from 'zod';
import { MockCloudService } from '../../services/mock-cloud.service.js';
import { UtilizationService } from './utilization.service.js';
// Custom lightweight tool metadata decorator to support both NitroStack runtime and standalone unit tests
function Tool(_options) {
    return function (..._args) { };
}
export class AnalysisTools {
    cloudService = new MockCloudService();
    utilizationService = new UtilizationService();
    async analyze(input, _ctx) {
        const metrics = await this.cloudService.getMetrics(input.resourceId);
        if (!metrics) {
            return { error: `Resource '${input.resourceId}' was not found in cloud inventory.` };
        }
        return this.utilizationService.classify(metrics);
    }
    async detectIdleWaste(_input, _ctx) {
        const [instances, directory] = await Promise.all([
            this.cloudService.getComputeInstances(),
            this.cloudService.getDirectory(),
        ]);
        const candidates = [];
        const excluded = [];
        for (const instance of instances) {
            const metrics = await this.cloudService.getMetrics(instance.instanceId);
            if (!metrics)
                continue;
            const classification = this.utilizationService.classify(metrics);
            const owner = directory.find((d) => d.ownerTag === instance.ownerTag);
            const ownerStatus = owner?.status ?? 'unknown';
            const monthlyCost = Number((instance.costPerHour * 730).toFixed(2));
            const item = {
                instanceId: instance.instanceId,
                name: instance.name,
                pattern: classification.pattern,
                ownerTag: instance.ownerTag,
                ownerStatus,
                monthlyCost,
                reason: '',
            };
            if (classification.pattern === 'periodic_burst') {
                item.reason = `Excluded: Workload displays a recurring batch/ETL spike pattern (${classification.spikeHourCount} spike hours up to ${classification.peakCpu}% CPU). Spared from termination.`;
                excluded.push(item);
            }
            else if (ownerStatus === 'departed' || classification.pattern === 'flat_idle') {
                item.reason = ownerStatus === 'departed'
                    ? `Candidate for Termination: Resource owner (${owner?.fullName ?? instance.ownerTag}) is marked as 'departed' in directory.`
                    : `Candidate for Termination: Resource is flat idle with average CPU utilization at ${classification.avgCpu}%.`;
                candidates.push(item);
            }
            else {
                item.reason = `Excluded: Resource actively utilized under pattern '${classification.pattern}' with owner status '${ownerStatus}'.`;
                excluded.push(item);
            }
        }
        return { candidates, excluded };
    }
}
__decorate([
    Tool({
        name: 'analyze_resource_utilization',
        description: "Evaluates an EC2 instance's 168-hour CPU metrics and classifies its workload pattern.",
        inputSchema: z.object({
            resourceId: z.string().describe('The EC2 instance ID to analyze'),
        }),
    })
], AnalysisTools.prototype, "analyze", null);
__decorate([
    Tool({
        name: 'detect_idle_waste',
        description: 'Scans all infrastructure assets to pinpoint confirmed zombie waste candidates.',
        inputSchema: z.object({}),
    })
], AnalysisTools.prototype, "detectIdleWaste", null);
