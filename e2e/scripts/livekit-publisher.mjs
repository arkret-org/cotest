// The browser receives only a short-lived publish-only ticket over stdin.
// The selected 1 kHz track and decoy 440 Hz track exercise SID selection.
import { chromium } from '@playwright/test';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const sdk = fileURLToPath(new URL('../../../inkson/assets/vendor/livekit-client.umd.min.js', import.meta.url));
let input;
let browser;
try {
  browser = await chromium.launch({ args: ['--autoplay-policy=no-user-gesture-required'] });
  const page = await browser.newPage();
  await page.addScriptTag({ path: sdk });
  input = createInterface({ input: process.stdin });
  let published = false;
  for await (const line of input) {
    if (!published) {
      const [url, ticket] = JSON.parse(line);
      if (!/^ws:\/\/127\.0\.0\.1:\d+$/.test(url)) throw new Error();
      const ids = await page.evaluate(async ([address, token]) => {
        const { Room, Track } = window.LivekitClient;
        const room = new Room();
        await room.connect(address, token, { autoSubscribe: false });
        const context = new AudioContext({ sampleRate: 48000 });
        await context.resume();
        async function publish(frequency, source) {
          const oscillator = context.createOscillator();
          oscillator.frequency.value = frequency;
          const gain = context.createGain();
          gain.gain.value = 0.15;
          const sink = context.createMediaStreamDestination();
          oscillator.connect(gain).connect(sink);
          oscillator.start();
          const [track] = sink.stream.getAudioTracks();
          return room.localParticipant.publishTrack(track, { source, dtx: false });
        }
        const selected = await publish(1000, Track.Source.Microphone);
        const other = await publish(440, Track.Source.ScreenShareAudio);
        window.withdraw = () => room.localParticipant.unpublishTrack(selected.track);
        window.finish = async () => { await room.disconnect(); await context.close(); };
        return [selected.trackSid, other.trackSid];
      }, [url, ticket]);
      published = true;
      console.log(JSON.stringify(ids));
    } else if (line === 'unpublish') {
      await page.evaluate(async () => { await window.withdraw(); });
      console.log('withdrawn');
    } else {
      throw new Error();
    }
  }
  if (published) await page.evaluate(() => window.finish());
} catch {
  // Never include the SDK error, URL parameters or ticket in test evidence.
  console.error('Chromium LiveKit publisher failed');
  process.exitCode = 1;
} finally {
  input?.close();
  process.stdin.destroy();
  await browser?.close();
}
