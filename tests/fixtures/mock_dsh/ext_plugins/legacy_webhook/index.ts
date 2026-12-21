export class LegacyWebhookDispatcher {
  send(event: string): void {}
}

export async function dispatchLegacyEvent(name: string): Promise<void> {}
