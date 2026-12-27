/* Status check. `moment` is mentioned only in this comment: require("moment") */
const { get } = require("axios");

async function fetchStatus(url) {
  const res = await get(url, { timeout: 5000 });
  return res.status;
}

module.exports = { fetchStatus };
