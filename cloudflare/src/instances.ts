/// Chooses which gateway container answers a request when a deployment runs
/// more than one.
///
/// One container is the default and keeps the name the Worker has always
/// used. More than one needs shared state: each standalone container would
/// have its own policy, sessions, rate limits and audit record, and requests
/// would land on them at random. So the Worker refuses a larger count unless
/// cluster mode is on.
///
/// Kept free of `@cloudflare/containers` imports so it is exercisable outside
/// the workers runtime.
export const INSTANCES_KEY = "GATEWAY_CONTAINER_INSTANCES";
export const MAX_INSTANCES = 20;

/// How long one Worker isolate believes a container's last readiness answer.
/// It bounds how long a container that stopped being ready can still be
/// chosen, and spares most requests the extra call.
export const READINESS_TTL_MS = 2_000;

export function containerInstances(env: object): number {
  const bindings = env as Record<string, unknown>;
  const value = bindings[INSTANCES_KEY];
  if (value === undefined || (typeof value === "string" && value.trim() === "")) {
    return 1;
  }
  if (typeof value !== "string" || !/^[1-9][0-9]?$/.test(value) || Number(value) > MAX_INSTANCES) {
    throw new Error(`instances.invalid_count: ${INSTANCES_KEY}`);
  }
  const instances = Number(value);
  if (instances > 1 && bindings.STATE_BACKEND !== "postgres") {
    throw new Error(`instances.shared_state_required: ${INSTANCES_KEY}`);
  }
  return instances;
}

/// Whether an idle container stays up. `instance` is the number the Worker
/// last asked it under. The one container of a single-container deployment is
/// never asked and has none, and a container numbered past the configured
/// count gets no more requests, so both go to sleep.
export function staysUp(instances: number, instance: number | undefined): boolean {
  return instances > 1 && instance !== undefined && instance < instances;
}

type Answer = { ready: boolean; until: number };

export class InstancePicker {
  private readonly answers = new Map<number, Answer>();

  constructor(
    private readonly now: () => number = Date.now,
    private readonly random: () => number = Math.random,
  ) {}

  /// A ready instance, starting the search at a random one so load spreads.
  /// With none ready it returns the one it started from: that container's own
  /// answer, or the wait for it to start, is better than one invented here.
  async pick(
    instances: number,
    isReady: (instance: number) => Promise<boolean>,
  ): Promise<number> {
    const first = Math.floor(this.random() * instances);
    for (let step = 0; step < instances; step += 1) {
      const instance = (first + step) % instances;
      if (await this.ready(instance, isReady)) {
        return instance;
      }
    }
    return first;
  }

  private async ready(
    instance: number,
    isReady: (instance: number) => Promise<boolean>,
  ): Promise<boolean> {
    const known = this.answers.get(instance);
    if (known !== undefined && known.until > this.now()) {
      return known.ready;
    }
    let ready = false;
    try {
      ready = await isReady(instance);
    } catch {
      // An instance that cannot be asked is not one to send a request to.
    }
    this.answers.set(instance, { ready, until: this.now() + READINESS_TTL_MS });
    return ready;
  }
}
