import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "@/types/env";

const listEnabledWorkflowsForTrigger = vi.hoisted(() => vi.fn(async () => []));
const createExecution = vi.hoisted(() => vi.fn(async () => true));

vi.mock("@/db/repositories", () => ({
  createAssetWorkflowsRepository: () => ({ listEnabledWorkflowsForTrigger }),
  createWorkflowExecutionsRepository: () => ({ createExecution }),
}));

import { dispatchWorkflowEvent } from "./event-bus";

const event = {
  type: "kyc_approved",
  organizationId: "org_1",
  projectId: "proj_1",
  eventKey: "evt_1",
  payload: {},
} as unknown as Parameters<typeof dispatchWorkflowEvent>[1];

describe("dispatchWorkflowEvent feature flag", () => {
  beforeEach(() => {
    listEnabledWorkflowsForTrigger.mockClear();
    createExecution.mockClear();
  });

  it("enqueues nothing and reads no rules when Asset Profiles is off", async () => {
    const env = { SDP_DEPLOYMENT_MODE: "self_hosted", ENVIRONMENT: "production" } as Env;
    expect(await dispatchWorkflowEvent(env, event)).toBe(0);
    expect(listEnabledWorkflowsForTrigger).not.toHaveBeenCalled();
    expect(createExecution).not.toHaveBeenCalled();
  });

  it("looks up rules when Asset Profiles is on", async () => {
    const env = {
      SDP_DEPLOYMENT_MODE: "self_hosted",
      SDP_FLAG_ASSET_PROFILES: "true",
    } as Env;
    expect(await dispatchWorkflowEvent(env, event)).toBe(0);
    expect(listEnabledWorkflowsForTrigger).toHaveBeenCalledTimes(1);
  });
});
