import type { Env } from '../../server/env';
import { handleInteraction } from '../../server/interactions';

export const onRequestPost: PagesFunction<Env> = (ctx) =>
  handleInteraction(ctx.request, ctx.env, new URL(ctx.request.url).origin);
