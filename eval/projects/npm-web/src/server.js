// Demo server for the evaluation. It is never run.
const express = require("express");
const _ = require("lodash");
const app = express();
app.get("/", (req, res) => res.json(_.pick(req.query, ["a", "b"])));
