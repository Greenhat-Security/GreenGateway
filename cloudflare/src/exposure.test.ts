import { describe, expect, it } from "vitest";

import { hiddenFromInternet } from "./exposure";

const at = (path: string) => new Request(`https://gateway.example${path}`);

describe("hiddenFromInternet", () => {
  it("hides the metrics unless the operator exposes them", () => {
    for (const value of [undefined, "", " ", "false"]) {
      expect(hiddenFromInternet(at("/metrics"), { GATEWAY_EXPOSE_METRICS: value })).toBe(true);
    }
    expect(hiddenFromInternet(at("/metrics?format=text"), {})).toBe(true);
    expect(hiddenFromInternet(at("/x/../metrics"), {})).toBe(true);
    expect(hiddenFromInternet(at("/metrics"), { GATEWAY_EXPOSE_METRICS: "true" })).toBe(false);
  });

  it("leaves every other path to the gateway", () => {
    for (const path of ["/", "/version", "/readyz", "/admin", "/api/metrics", "/metrics/x"]) {
      expect(hiddenFromInternet(at(path), {})).toBe(false);
    }
  });

  it.each(["yes", "TRUE", "1", true])("refuses the value %j without echoing it", (value) => {
    expect(() => hiddenFromInternet(at("/"), { GATEWAY_EXPOSE_METRICS: value })).toThrow(
      new Error("exposure.invalid_value: GATEWAY_EXPOSE_METRICS"),
    );
  });
});
