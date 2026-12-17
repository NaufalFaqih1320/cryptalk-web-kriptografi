/**
 * Face recognition di browser (@vladmandic/face-api, model dimuat dari /models, tanpa internet).
 * Yang dikirim ke server hanya descriptor 128 angka (bukan foto). Pencocokan dilakukan server.
 *
 * Liveness: pengguna diminta BERKEDIP. Kedipan dideteksi dari Eye Aspect Ratio (EAR) pada
 * 68 landmark wajah; foto diam tidak akan lolos.
 * Batas: video rekaman yang berkedip masih bisa mengelabui (tidak ada deteksi kedalaman/IR).
 */
export const FACE_LIVENESS =
  (import.meta.env.VITE_FACE_LIVENESS ?? "true") !== "false";

type FaceApi = typeof import("@vladmandic/face-api");
let apiPromise: Promise<FaceApi> | null = null;

async function loadFaceApi(): Promise<FaceApi> {
  if (!apiPromise) {
    apiPromise = (async () => {
      const faceapi = await import("@vladmandic/face-api");
      await (faceapi.tf as unknown as { ready: () => Promise<void> }).ready();
      const base = `${import.meta.env.BASE_URL}models`;
      await Promise.all([
        faceapi.nets.tinyFaceDetector.loadFromUri(base),
        faceapi.nets.faceLandmark68Net.loadFromUri(base),
        faceapi.nets.faceRecognitionNet.loadFromUri(base),
      ]);
      return faceapi;
    })();
    apiPromise.catch(() => (apiPromise = null));
  }
  return apiPromise;
}

export const warmUpFace = () => loadFaceApi().catch(() => {});

export async function startCamera(
  video: HTMLVideoElement
): Promise<MediaStream> {
  if (!navigator.mediaDevices?.getUserMedia)
    throw new Error("Kamera tidak tersedia. Buka lewat http://localhost:5173");
  const stream = await navigator.mediaDevices.getUserMedia({
    video: { width: 640, height: 480, facingMode: "user" },
    audio: false,
  });
  video.srcObject = stream;
  await video.play();
  return stream;
}

type Pt = { x: number; y: number };
const dist = (a: Pt, b: Pt) => Math.hypot(a.x - b.x, a.y - b.y);
/** Eye Aspect Ratio: ~0.3 mata terbuka, < 0.2 mata tertutup. */

const ear = (p: Pt[]): number => {
  if (p.length !== 6) return 0;

  const horizontal = dist(p[0], p[3]);

  if (!Number.isFinite(horizontal) || horizontal < 1) {
    return 0;
  }

  const vertical1 = dist(p[1], p[5]);
  const vertical2 = dist(p[2], p[4]);

  const result = (vertical1 + vertical2) / (2 * horizontal);

  return Number.isFinite(result) ? result : 0;
};

const NEEDED_SAMPLES = 3;

export async function captureFace(
  video: HTMLVideoElement,
  onStatus: (text: string) => void,
  options: {
    liveness?: boolean;
    timeoutMs?: number;
    signal?: { cancelled: boolean };
  } = {}
): Promise<number[]> {
  const liveness = options.liveness ?? FACE_LIVENESS;
  const timeoutMs = options.timeoutMs ?? 25000;

  onStatus("Memuat model pengenalan wajah...");
  const faceapi = await loadFaceApi();

  const detector = new faceapi.TinyFaceDetectorOptions({
    inputSize: 320,
    scoreThreshold: 0.5,
  });

  const samples: Float32Array[] = [];

  const CALIBRATION_FRAMES = 8;
  const NEEDED_SAMPLES = 3;
  const MIN_OPEN_EAR = 0.18;

  let calibrationValues: number[] = [];
  let openEyeBaseline = 0;

  let blinkState: "open" | "closed" = "open";
  let closedFrames = 0;
  let blinked = !liveness;

  const started = Date.now();

  while (Date.now() - started < timeoutMs) {
    if (options.signal?.cancelled) {
      throw new Error("Dibatalkan");
    }

    const det = await faceapi
      .detectSingleFace(video, detector)
      .withFaceLandmarks()
      .withFaceDescriptor();

    if (!det) {
      onStatus("Wajah tidak terdeteksi — hadapkan wajah ke kamera");
    } else if (det.detection.box.width < video.videoWidth * 0.2) {
      onStatus("Dekatkan wajah ke kamera");
    } else {
      const pts = det.landmarks.positions;

      const openness = (ear(pts.slice(36, 42)) + ear(pts.slice(42, 48))) / 2;

      console.log(
        "EAR:",
        openness.toFixed(3),
        "| Baseline:",
        openEyeBaseline.toFixed(3),
        "| Threshold:",
        (openEyeBaseline * 0.72).toFixed(3)
      );

      if (liveness && openEyeBaseline === 0) {
        if (openness > MIN_OPEN_EAR) {
          calibrationValues.push(openness);
        }

        onStatus("Kalibrasi mata... tahan mata tetap terbuka");

        if (calibrationValues.length >= CALIBRATION_FRAMES) {
          const sorted = [...calibrationValues].sort((a, b) => a - b);
          openEyeBaseline = sorted[Math.floor(sorted.length / 2)];

          onStatus("Kalibrasi selesai. Silakan KEDIPKAN mata Anda");
        }
      } else if (liveness && !blinked) {
        const closeThreshold = openEyeBaseline * 0.90;
        const reopenThreshold = openEyeBaseline * 0.95;

        if (blinkState === "open") {
          if (openness < closeThreshold) {
            blinkState = "closed";
            closedFrames = 1;
            onStatus("Mata tertutup, buka kembali...");
          }
        } else {
          if (openness < closeThreshold) {
            closedFrames++;
          } else if (openness >= reopenThreshold) {
            if (closedFrames >= 1 && closedFrames <= 8) {
              blinked = true;
              onStatus("Kedipan berhasil terdeteksi!");
            }

            blinkState = "open";
            closedFrames = 0;
          }

          if (closedFrames > 8) {
            blinkState = "open";
            closedFrames = 0;
          }
        }
      }

      const readyForSamples =
        !liveness || (blinked && openness > openEyeBaseline * 0.8);

      if (readyForSamples) {
        samples.push(det.descriptor);

        onStatus("Menyimpan pola wajah...");
      }

      if (blinked && samples.length >= NEEDED_SAMPLES) {
        const mean = new Array<number>(128).fill(0);

        for (const sample of samples) {
          sample.forEach((value, index) => {
            mean[index] += value / samples.length;
          });
        }

        return mean;
      }
    }

    await new Promise((resolve) => setTimeout(resolve, 60));
  }

  throw new Error(
    liveness && openEyeBaseline === 0
      ? "Kalibrasi mata gagal. Pastikan kedua mata terlihat jelas."
      : liveness && !blinked
      ? "Kedipan tidak terdeteksi. Coba lagi dengan cahaya cukup."
      : "Wajah tidak terdeteksi tepat waktu. Coba lagi."
  );
}
