/**
 * Illustrative integration only. `stagingSink` must write into a private temporary
 * object/file and publish it atomically only from commit().
 */
export async function protectLargeBackup(julyses, sourceChunks, backupAdapter) {
  const options = {
    segment: 'storage/backup',
    resource: 'backup/nightly/current',
    purpose: 'backup-payload',
    keyRef: 'backup/master'
  };
  for await (const frame of julyses.streaming.seal(sourceChunks, options)) {
    await backupAdapter.appendFrame(frame);
  }
}

export async function restoreLargeBackup(julyses, frames, stagingSink) {
  return julyses.streaming.open(frames, {
    segment: 'storage/backup',
    resource: 'backup/nightly/current',
    purpose: 'backup-payload',
    keyRef: 'backup/master'
  }, stagingSink);
}
