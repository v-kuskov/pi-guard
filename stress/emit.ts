import { writeFileSync } from "node:fs";
import { SAFE, UNSAFE, BORDERLINE } from "./corpus.ts";
writeFileSync("stress/corpus.json", JSON.stringify({ SAFE, UNSAFE, BORDERLINE }, null, 2));
console.log("corpus.json written:", SAFE.length, UNSAFE.length, BORDERLINE.length);
