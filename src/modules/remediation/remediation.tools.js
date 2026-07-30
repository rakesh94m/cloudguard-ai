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
export class RemediationTools {
    cloudService = new MockCloudService();
    async generatePlan(input, _ctx) {
        const rawFindings = await this.cloudService.getSecurityFindings();
        const finding = rawFindings.find((f) => (f.findingId ?? f.id) === input.findingId);
        if (!finding) {
            return { error: `Security finding ID '${input.findingId}' was not found in inventory.` };
        }
        const findingId = finding.findingId ?? finding.id;
        const resClean = finding.resourceId.replace(/[^a-zA-Z0-9]/g, '_');
        let terraformHcl = '';
        let blastRadius = '';
        let rollbackStep = '';
        if (finding.title.toLowerCase().includes('s3') || findingId.includes('s3')) {
            terraformHcl = [
                `# Remediation for S3 Public Bucket Exposure (${finding.resourceId})`,
                `resource "aws_s3_bucket_public_access_block" "block_public_${resClean}" {`,
                `  bucket                  = "${finding.resourceId}"`,
                `  block_public_acls       = true`,
                `  block_public_policy     = true`,
                `  ignore_public_acls      = true`,
                `  restrict_public_buckets = true`,
                `}`
            ].join('\n');
            blastRadius = 'Low impact. Restricts public bucket access; internal application IAM roles remain unaffected.';
            rollbackStep = 'Set block_public_policy = false via Terraform apply if public read is explicitly required.';
        }
        else if (finding.title.toLowerCase().includes('ssh') || findingId.includes('sg')) {
            terraformHcl = [
                `# Remediation for Open SSH Security Group (${finding.resourceId})`,
                `resource "aws_security_group_rule" "restrict_ssh_${resClean}" {`,
                `  type              = "ingress"`,
                `  from_port         = 22`,
                `  to_port           = 22`,
                `  protocol          = "tcp"`,
                `  cidr_blocks       = ["10.0.0.0/8"]`,
                `  security_group_id = "${finding.resourceId}"`,
                `}`
            ].join('\n');
            blastRadius = 'Medium impact. External SSH connections outside corporate CIDR 10.0.0.0/8 will be severed.';
            rollbackStep = 'Restore 0.0.0.0/0 ingress rule in emergency rollback state.';
        }
        else {
            terraformHcl = [
                `# Generic Policy Patch (${finding.resourceId})`,
                `resource "aws_resource_policy_attachment" "secure_${resClean}" {`,
                `  target_id = "${finding.resourceId}"`,
                `}`
            ].join('\n');
            blastRadius = 'Low impact. Configured scoped IAM policy boundary guardrail.';
            rollbackStep = 'Revert IAM policy attachment to previous version revision.';
        }
        return {
            planId: `plan-${Date.now()}`,
            findingId,
            resourceId: finding.resourceId,
            executionMode: 'DRY_RUN_ONLY',
            terraformHcl,
            blastRadius,
            rollbackStep,
        };
    }
}
__decorate([
    Tool({
        name: 'generate_remediation_plan',
        description: 'Drafts a non-destructive Terraform fix for a security finding',
        inputSchema: z.object({
            findingId: z.string().describe('The finding ID to generate a plan for'),
        }),
    })
], RemediationTools.prototype, "generatePlan", null);
