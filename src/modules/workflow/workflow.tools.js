var __decorate = (this && this.__decorate) || function (decorators, target, key, desc) {
    var c = arguments.length, r = c < 3 ? target : desc === null ? desc = Object.getOwnPropertyDescriptor(target, key) : desc, d;
    if (typeof Reflect === "object" && typeof Reflect.decorate === "function") r = Reflect.decorate(decorators, target, key, desc);
    else for (var i = decorators.length - 1; i >= 0; i--) if (d = decorators[i]) r = (c < 3 ? d(r) : c > 3 ? d(target, key, r) : d(target, key)) || r;
    return c > 3 && r && Object.defineProperty(target, key, r), r;
};
import { z } from 'zod';
import { HumanApprovalGuard, approvalRegistry } from '../../guards/human-approval.guard.js';
const changeRequestsStore = new Map();
function Tool(_options) {
    return function (..._args) { };
}
function UseGuards(_guard) {
    return function (..._args) { };
}
export class WorkflowTools {
    async create(input, _ctx) {
        const requestId = `cr-${Date.now()}`;
        const cr = {
            requestId,
            planId: input.planId,
            approver: input.approver,
            status: 'PENDING',
            createdAt: new Date().toISOString(),
        };
        changeRequestsStore.set(requestId, cr);
        return cr;
    }
    async approve(input, _ctx) {
        const cr = changeRequestsStore.get(input.requestId);
        if (!cr) {
            return { error: `Change request '${input.requestId}' not found.` };
        }
        // Register decision in guard registry
        approvalRegistry.set(input.requestId, input.decision);
        cr.status = input.decision === 'approved' ? 'APPROVED' : 'REJECTED';
        cr.decisionAt = new Date().toISOString();
        changeRequestsStore.set(input.requestId, cr);
        return cr;
    }
}
__decorate([
    Tool({
        name: 'create_change_request',
        description: 'Creates a pending human-in-the-loop change request for a remediation plan',
        inputSchema: z.object({
            planId: z.string().describe('The ID of the remediation plan'),
            approver: z.string().describe('Email or ID of the assigned human approver'),
        }),
    })
], WorkflowTools.prototype, "create", null);
__decorate([
    Tool({
        name: 'approve_change_request',
        description: 'Records a human approval or rejection decision for a change request',
        inputSchema: z.object({
            requestId: z.string().describe('The change request ID'),
            decision: z.enum(['approved', 'rejected']).describe('Human decision'),
        }),
    }),
    UseGuards(HumanApprovalGuard)
], WorkflowTools.prototype, "approve", null);
