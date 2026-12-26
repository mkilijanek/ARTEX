// Diagnostic report uses exactly the same classifier and measurement model as the bundle gate.
import { classify, collectBuild, deployableJsGzip, loadException } from "./bundle-size.mjs";

const cfg = loadException();
const model = collectBuild(process.argv[2], undefined, cfg?.entryMarker);
const cls = classify(model, cfg);
const total = deployableJsGzip(model);
console.log(
  JSON.stringify(
    {
      ...cls,
      totalJsGzip: total,
      totalJsRaw: Object.values(model.files)
        .filter((f) => f.kind === "js")
        .reduce((n, f) => n + f.raw, 0),
      ordinaryJsGzip: total - cls.pdfJsGzip,
      assets: Object.fromEntries(
        [
          ...new Set([
            ...cls.pdfJs,
            ...cls.pdfFonts,
            ...cls.reservedFonts,
            ...cls.ordinaryWorkerJs,
            ...cls.unattributedFonts,
          ]),
        ].map((p) => [p, model.files[p]]),
      ),
    },
    null,
    2,
  ),
);
if (!cls.active) process.exitCode = 1;
