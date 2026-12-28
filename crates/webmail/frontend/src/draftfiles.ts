// The attachments of a message being written: files of its own, and those that
// live in a message in a folder (the draft it is saved as, or the original).

export type Upload = { filename: string; content_type: string; data: string; size: number };
export type Stored = { folder: string; uid: number; uidvalidity?: number; index: number; filename: string; size: number };
type Files = { stored: Stored[]; uploads: Upload[] };
/**
 * The attachments after a save, when they live in the draft: those `sent` with
 * it that are still there `now`, by their place in it, and those added since.
 */
export function filesAfterSave(sent: Files, now: Files, saved: Stored[]): Files {
  // The server puts the new ones first.
  const kept = [...sent.uploads.map((file) => now.uploads.includes(file)), ...sent.stored.map((file) => now.stored.includes(file))];
  return {
    stored: kept.length === saved.length ? saved.filter((_, index) => kept[index]) : saved,
    uploads: now.uploads.filter((file) => !sent.uploads.includes(file)),
  };
}
