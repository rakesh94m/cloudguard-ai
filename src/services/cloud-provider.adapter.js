import { z } from 'zod';
export const ComputeInstanceSchema = z.object({
    instanceId: z.string(),
    name: z.string(),
    instanceType: z.string(),
    state: z.enum(['running', 'stopped', 'terminated']),
    ownerTag: z.string(),
    teamTag: z.string(),
    costPerHour: z.number().positive(),
});
export const MetricsSeriesSchema = z.object({
    instanceId: z.string(),
    cpuHourly: z.array(z.number()).length(168),
});
export const DirectoryRecordSchema = z.object({
    ownerTag: z.string(),
    fullName: z.string(),
    email: z.string().email(),
    status: z.enum(['active', 'departed']),
    department: z.string(),
});
export const SecurityFindingSchema = z.object({
    id: z.string(),
    resourceId: z.string(),
    severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']),
    title: z.string(),
    description: z.string(),
});
