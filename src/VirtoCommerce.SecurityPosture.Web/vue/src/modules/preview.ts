// The "Preview features" setting (SecurityPosture.PreviewFeatures, off by default): screens still being shaped — My
// findings, owners and due dates, approvers for a while — show only when it is on. Read once from the summary, which
// every reader of the module can load; the home refreshes it on each load.
import { ref } from "vue";
import { api } from "./api";

export const previewFeatures = ref(false);

let loading: Promise<void> | undefined;

export function loadPreviewFeatures(force = false): Promise<void> {
  if (!loading || force) {
    loading = api
      .summary()
      .then((s) => {
        previewFeatures.value = !!s.previewFeatures;
      })
      .catch(() => {
        // the module's summary isn't there for this user: keep the preview features off
      });
  }
  return loading;
}

/** the home already has the summary: no second request */
export function setPreviewFeatures(value: boolean | undefined) {
  previewFeatures.value = !!value;
  loading = Promise.resolve();
}
