/// Which of the gateway's own paths the Worker keeps off the internet.
///
/// The gateway answers `/metrics` without a sign-in, because a scraper
/// normally reaches it over a private network. A Worker has none: whatever
/// it forwards, anyone can ask for. So the Worker answers `/metrics` itself,
/// with `404`, unless the operator has said otherwise.
///
/// Kept free of `@cloudflare/containers` imports so it is exercisable outside
/// the workers runtime.
export const EXPOSE_METRICS_KEY = "GATEWAY_EXPOSE_METRICS";

/// `/metrics` is the only spelling to refuse: the gateway matches the path as
/// it arrives, so an encoded or longer one never reaches its metrics route.
export function hiddenFromInternet(request: Request, env: object): boolean {
  const value = (env as Record<string, unknown>)[EXPOSE_METRICS_KEY];
  const blank =
    value === undefined || (typeof value === "string" && value.trim() === "");
  if (!blank && value !== "true" && value !== "false") {
    throw new Error(`exposure.invalid_value: ${EXPOSE_METRICS_KEY}`);
  }
  return value !== "true" && new URL(request.url).pathname === "/metrics";
}
