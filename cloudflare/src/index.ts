import { Container, getContainer } from "@cloudflare/containers";
import type { StopParams } from "@cloudflare/containers";

import { withForwardedClientIdentity } from "./forwarded";
import {
  buildGreenGatewayContainerEnv,
  CONTAINER_PING_ENDPOINT,
  CONTAINER_PORT,
  type GreenGatewayWorkerEnv,
} from "./config";
import { hiddenFromInternet } from "./exposure";
import { containerInstances, InstancePicker, staysUp } from "./instances";

const READINESS_TIMEOUT_MS = 2_000;
const INSTANCE_STORAGE_KEY = "greengateway:instance";

export interface Env extends GreenGatewayWorkerEnv {
  GREENGATEWAY_CONTAINER: DurableObjectNamespace<GreenGatewayContainer>;
  GATEWAY_CONTAINER_INSTANCES?: string;
  GATEWAY_EXPOSE_METRICS?: string;
}

export class GreenGatewayContainer extends Container<Env> {
  defaultPort = CONTAINER_PORT;
  sleepAfter = "10m";
  pingEndpoint = CONTAINER_PING_ENDPOINT;

  private readonly instances: number;
  private instance: number | undefined;
  private starting: Promise<void> | undefined;

  constructor(ctx: DurableObjectState<{}>, env: Env) {
    super(ctx, env, {
      envVars: buildGreenGatewayContainerEnv(env),
    });
    this.instances = containerInstances(env);
  }

  /// Whether this container's gateway accepts work now, by its own `/readyz`.
  /// A container that is not up is started in the background, so the caller
  /// can use another one meanwhile.
  ///
  /// The container keeps the number it is asked under, so that it can still
  /// tell after a deploy whether the Worker sends requests to it.
  async ready(instance: number): Promise<boolean> {
    if (this.instance !== instance) {
      await this.ctx.storage.put(INSTANCE_STORAGE_KEY, instance);
      this.instance = instance;
    }
    const { status } = await this.getState();
    if (this.ctx.container?.running !== true || status !== "healthy") {
      this.starting ??= this.startAndWaitForPorts()
        .catch((error: unknown) => {
          console.error("GreenGateway container did not start", error);
        })
        .finally(() => {
          this.starting = undefined;
        });
      this.ctx.waitUntil(this.starting);
      return false;
    }
    const response = await this.containerFetch("http://localhost/readyz", {
      signal: AbortSignal.timeout(READINESS_TIMEOUT_MS),
    });
    await response.body?.cancel();
    return response.ok;
  }

  /// One container sleeps when idle, as it always has. Several are there to
  /// cover for each other, so they stay up, except one that a smaller count
  /// has left without requests.
  override async onActivityExpired(): Promise<void> {
    const instance =
      this.instance ?? (await this.ctx.storage.get<number>(INSTANCE_STORAGE_KEY));
    if (staysUp(this.instances, instance)) {
      this.renewActivityTimeout();
      return;
    }
    await super.onActivityExpired();
  }

  override onStart(): void {
    console.log("GreenGateway container started");
  }

  override onStop(params: StopParams): void {
    console.log("GreenGateway container stopped", params);
  }

  override onError(error: unknown): unknown {
    console.error("GreenGateway container error", error);
    throw error;
  }
}

const picker = new InstancePicker();

async function gatewayContainer(env: Env) {
  const instances = containerInstances(env);
  if (instances === 1) {
    return getContainer(env.GREENGATEWAY_CONTAINER);
  }
  const instance = (index: number) =>
    getContainer(env.GREENGATEWAY_CONTAINER, `instance-${index}`);
  return instance(await picker.pick(instances, (index) => instance(index).ready(index)));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (hiddenFromInternet(request, env)) {
      return new Response(null, { status: 404 });
    }
    const container = await gatewayContainer(env);
    return container.fetch(withForwardedClientIdentity(request));
  },
} satisfies ExportedHandler<Env>;
