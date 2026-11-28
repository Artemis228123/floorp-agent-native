/**
 * Gecko JSWindowActorParent for Floorp Agent-Native.
 * Coordinates per-tab queries from parent chrome scope without DevTools/CDP.
 */

export class AgentNativeParent extends JSWindowActorParent {
  receiveMessage(message) {
    // Child lifecycle signals (e.g. navigation cleared WeakMap refs)
    if (message.name === 'AgentNative:PageHidden') {
      return { acknowledged: true };
    }
    return null;
  }
}
