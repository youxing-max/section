import { previewRoute as route } from '../../lib/edge-readonly.mjs';

const handler = route('healthz');

export const onRequest = handler;
