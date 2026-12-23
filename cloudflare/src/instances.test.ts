import { describe, expect, it, vi } from "vitest";

import {
  containerInstances,
  InstancePicker,
  MAX_INSTANCES,
  READINESS_TTL_MS,
  staysUp,
} from "./instances";

describe("containerInstances", () => {
  it("runs one container unless asked for more", () => {
    expect(containerInstances({})).toBe(1);
    expect(containerInstances({ GATEWAY_CONTAINER_INSTANCES: " " })).toBe(1);
    expect(containerInstances({ GATEWAY_CONTAINER_INSTANCES: "1" })).toBe(1);
  });

  it("runs several only over shared state", () => {
    expect(
      containerInstances({ GATEWAY_CONTAINER_INSTANCES: "3", STATE_BACKEND: "postgres" }),
    ).toBe(3);
    for (const backend of [undefined, "sqlite", ""]) {
      expect(() =>
        containerInstances({ GATEWAY_CONTAINER_INSTANCES: "2", STATE_BACKEND: backend }),
      ).toThrow(new Error("instances.shared_state_required: GATEWAY_CONTAINER_INSTANCES"));
    }
  });

  it.each(["0", "-1", "1.5", "two", " 2", "02", String(MAX_INSTANCES + 1), "100", 2])(
    "refuses the count %j without echoing it",
    (value) => {
      expect(() =>
        containerInstances({ GATEWAY_CONTAINER_INSTANCES: value, STATE_BACKEND: "postgres" }),
      ).toThrow(new Error("instances.invalid_count: GATEWAY_CONTAINER_INSTANCES"));
    },
  );
});

describe("staysUp", () => {
  it("keeps every container of the configured set up", () => {
    expect([0, 1, 2].map((instance) => staysUp(3, instance))).toEqual([true, true, true]);
  });

  it("lets a container go once the count no longer reaches it", () => {
    expect(staysUp(2, 2)).toBe(false);
    expect(staysUp(1, 0)).toBe(false);
  });

  it("lets the container of a single-container deployment sleep, also after scaling up", () => {
    expect(staysUp(1, undefined)).toBe(false);
    expect(staysUp(3, undefined)).toBe(false);
  });
});

describe("InstancePicker", () => {
  it("spreads requests over every instance", async () => {
    let draw = 0;
    const picker = new InstancePicker(() => 0, () => draw);
    const picked = [];
    for (draw of [0, 0.4, 0.99]) {
      picked.push(await picker.pick(3, async () => true));
    }
    expect(picked).toEqual([0, 1, 2]);
  });

  it("passes over an instance that is not ready or cannot be asked", async () => {
    const picker = new InstancePicker(() => 0, () => 0.4);
    const picked = await picker.pick(3, async (instance) => {
      if (instance === 1) throw new Error("unreachable");
      return instance === 0;
    });
    expect(picked).toBe(0);
  });

  it("falls back to its first choice when none is ready", async () => {
    const picker = new InstancePicker(() => 0, () => 0.4);
    expect(await picker.pick(3, async () => false)).toBe(1);
  });

  it("asks again once an answer is old, so a recovered instance returns", async () => {
    let now = 0;
    let healthy = false;
    const isReady = vi.fn(async (instance: number) => instance === 1 || healthy);
    const picker = new InstancePicker(() => now, () => 0);

    expect(await picker.pick(2, isReady)).toBe(1);
    healthy = true;
    now = READINESS_TTL_MS - 1;
    expect(await picker.pick(2, isReady)).toBe(1);
    expect(isReady).toHaveBeenCalledTimes(2);

    now = READINESS_TTL_MS;
    expect(await picker.pick(2, isReady)).toBe(0);
    expect(isReady).toHaveBeenCalledTimes(3);
  });
});
