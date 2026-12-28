// SPDX-License-Identifier: MIT
// Copyright (c) 2026 yang360

// Showing a change before it is made. While a tool call runs in previewScope,
// the API client and the SSH executor record its writes and send none of them,
// whatever the tool does, so no tool has to hold back its own writes.
import { AsyncLocalStorage } from 'node:async_hooks';

/** A write that was held back. For SSH, `path` is the command or interpreter. */
export interface PlannedRequest { method: 'POST' | 'PUT' | 'DELETE' | 'SSH'; path: string; data?: any }

/** What a call would change, as shown before it is confirmed. */
export interface ChangePreview {
  /** What it does, e.g. "delete firewall rule". */
  action: string;
  /** What is stored now; null when it is created. Left out when there is no single thing to show. */
  before?: unknown;
  /** What will be stored; null when it is deleted. */
  after?: unknown;
  warnings?: string[];
  /** What applying does to the network. */
  effect: string;
}

/** Set by the registry (src/features/registry.ts) around a call that is only previewed. */
export const previewScope = new AsyncLocalStorage<{ planned: PlannedRequest[] }>();
export const previewing = (): boolean => previewScope.getStore() !== undefined;

export const PREVIEW_NEXT = 'Nothing was changed. To save and apply this, call again with the same arguments and confirm=true.';
/** The argument that turns a preview into the change. */
export const CONFIRM = { type: 'boolean', description: 'Save and apply. Without it the call only shows the change, before and after', default: false } as const;

export const RULES_EFFECT = 'Applying reloads the firewall rules: the change is live at once, and nothing undoes it automatically. ' +
  'It also activates changes that someone else saved but did not apply.';
