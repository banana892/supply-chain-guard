const helper = require("jest-fake-helper");
const { render } = require("../src/render.mjs");
helper.check(render("<%= name %>", { name: "x" }));
