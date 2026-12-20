import { previewRoute as route } from '../../../../lib/edge-readonly.mjs';

export const onRequest = route('api/report/:id/compare');
