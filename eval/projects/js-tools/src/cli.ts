// Demo CLI for the evaluation. It is never run.
import minimist from "minimist";
import { render } from "./render.mjs";
import { fetchStatus } from "./http";

const args = minimist(process.argv.slice(2));
console.log(render(String(args.template), { name: args.name }));
fetchStatus(String(args.url)).then((code: number) => console.log(code));
