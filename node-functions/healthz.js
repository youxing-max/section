// 与本地 /healthz 对齐的别名（云端同时保留 /api/healthz）
import { previewRoute as route } from '../lib/edge-readonly.mjs';

export const onRequest = route('healthz');
