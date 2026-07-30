export const approvalRegistry = new Map();
export class HumanApprovalGuard {
    canActivate(context) {
        const input = context?.input;
        const requestId = input?.requestId;
        if (!requestId) {
            return false;
        }
        const recordedDecision = approvalRegistry.get(requestId);
        return recordedDecision === 'approved';
    }
}
