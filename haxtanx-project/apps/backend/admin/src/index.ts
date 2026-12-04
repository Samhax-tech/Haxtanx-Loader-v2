import { Router, type Request, type Response } from 'express';
import type { ApiResponse } from '@haxtanx/shared';

export interface AdminModuleStatus {
  module: string;
  phase: string;
  implemented: boolean;
  timestamp: string;
}

export const ADMIN_MODULE_NAME = '@haxtanx/admin';

/**
 * Phase 1 structural skeleton for the Admin backend module.
 * Authentication, RBAC, and administrative business operations are deferred to later phases.
 */
export function createAdminRouter(): Router {
  const router = Router();

  router.get('/status', (_req: Request, res: Response<ApiResponse<AdminModuleStatus>>) => {
    res.status(200).json({
      success: true,
      data: {
        module: ADMIN_MODULE_NAME,
        phase: 'phase-1-skeleton',
        implemented: false,
        timestamp: new Date().toISOString()
      }
    });
  });

  return router;
}
