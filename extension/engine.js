/* PhishGuard — in-browser model engine.
   Walks the exported RandomForest (model.js) over the features from
   features.js. Same verdict thresholds as the server app:
   >= 0.65 PHISHING, >= 0.40 SUSPICIOUS, else LIKELY SAFE. */

function pgPredictProba(url) {
  const feats = pgExtractFeatures(url);
  const order = PG_MODEL.features;
  const x = order.map(name => feats[name]);
  let sum = 0;
  for (const tree of PG_MODEL.trees) {
    let node = 0;
    while (tree.l[node] !== -1) {
      node = x[tree.f[node]] <= tree.th[node] ? tree.l[node] : tree.r[node];
    }
    sum += tree.p[node];
  }
  return sum / PG_MODEL.trees.length;
}

function pgCheck(url) {
  const prob = pgPredictProba(url);
  let reasons = pgExplain(url);
  let verdict, level;
  if (prob >= 0.65) {
    verdict = "PHISHING"; level = "high";
    if (!reasons.length) reasons = ["The model found several phishing-like patterns in this link."];
  } else if (prob >= 0.40) {
    verdict = "SUSPICIOUS"; level = "medium";
    if (!reasons.length) reasons = ["Some patterns look unusual — verify the link before logging in or making a payment."];
  } else {
    verdict = "LIKELY SAFE"; level = "low";
    if (!reasons.length) reasons = ["No major warning signs were found. Always exercise caution with unfamiliar links."];
  }
  return {
    url, verdict, risk_level: level,
    phishing_probability: Math.round(prob * 10000) / 10000,
    risk_percent: Math.round(prob * 1000) / 10,
    reasons,
  };
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { pgCheck, pgPredictProba };
}
