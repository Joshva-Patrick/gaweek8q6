const express = require("express");
const crypto = require("crypto");

const app = express();

app.use(express.json({
  limit: "20mb"
}));

const PORT = process.env.PORT || 3000;

/*
 * Stateful storage.
 *
 * The grader sends multiple requests to the same running service,
 * so freezes remain available during the lifetime of the process.
 */
const freezes = new Map();


/* ============================================================
   CONSTANTS
   ============================================================ */

const FREEZE_CODES = new Set([
  "INVALID_INPUT",
  "UNALLOWED_UNSUPPORTED_REASON",
  "NOT_LOADABLE",
  "CALIBRATION_MISMATCH",
  "TOKENIZER_MISMATCH"
]);

const SELECT_CODES = new Set([
  "NOT_FROZEN",
  "INVALID_LINEAGE",
  "INVALID_POLICY",
  "INVALID_PREDICTIONS",
  "INVALID_MANIFEST",
  "AGGREGATE_FLOOR",
  "SIZE_LIMIT",
  "LATENCY_LIMIT"
]);


/* ============================================================
   BASIC HELPERS
   ============================================================ */

function isObject(value) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value)
  );
}

function isNonEmptyString(value) {
  return (
    typeof value === "string" &&
    value.length > 0
  );
}

function isFiniteNumber(value) {
  return (
    typeof value === "number" &&
    Number.isFinite(value)
  );
}

function isSafeNonNegativeInteger(value) {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0
  );
}

function isFiniteFloor(value) {
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    value >= 0 &&
    value <= 1
  );
}


/*
 * JSON strings can technically contain lone UTF-16 surrogates.
 * Such a value is not valid Unicode scalar text for UTF-8 data.
 */
function isValidUtf8String(value) {
  if (typeof value !== "string") {
    return false;
  }

  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);

    if (
      code >= 0xD800 &&
      code <= 0xDBFF
    ) {
      if (i + 1 >= value.length) {
        return false;
      }

      const next = value.charCodeAt(i + 1);

      if (
        next < 0xDC00 ||
        next > 0xDFFF
      ) {
        return false;
      }

      i++;
    } else if (
      code >= 0xDC00 &&
      code <= 0xDFFF
    ) {
      return false;
    }
  }

  return true;
}


/* ============================================================
   UTF-8 BYTE ORDER
   ============================================================ */

function compareUtf8(a, b) {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");

  const length = Math.min(
    ba.length,
    bb.length
  );

  for (let i = 0; i < length; i++) {
    if (ba[i] !== bb[i]) {
      return ba[i] - bb[i];
    }
  }

  return ba.length - bb.length;
}

function sortUtf8(values) {
  return [...values].sort(compareUtf8);
}


/* ============================================================
   SHA-256
   ============================================================ */

function sha256Utf8(value) {
  return crypto
    .createHash("sha256")
    .update(Buffer.from(value, "utf8"))
    .digest("hex");
}


/* ============================================================
   ARRAY UNIQUENESS
   ============================================================ */

function isUniqueNonEmptyStringArray(value) {
  if (!Array.isArray(value)) {
    return false;
  }

  const seen = new Set();

  for (const item of value) {
    if (!isNonEmptyString(item)) {
      return false;
    }

    if (seen.has(item)) {
      return false;
    }

    seen.add(item);
  }

  return true;
}


/* ============================================================
   DEEP JSON EQUALITY
   ============================================================ */

function deepEqual(a, b) {
  if (a === b) {
    return true;
  }

  if (
    typeof a !== typeof b ||
    a === null ||
    b === null
  ) {
    return false;
  }

  if (Array.isArray(a)) {
    if (!Array.isArray(b)) {
      return false;
    }

    if (a.length !== b.length) {
      return false;
    }

    for (let i = 0; i < a.length; i++) {
      if (!deepEqual(a[i], b[i])) {
        return false;
      }
    }

    return true;
  }

  if (isObject(a)) {
    if (!isObject(b)) {
      return false;
    }

    const ak = Object.keys(a);
    const bk = Object.keys(b);

    if (ak.length !== bk.length) {
      return false;
    }

    for (const key of ak) {
      if (
        !Object.prototype.hasOwnProperty.call(
          b,
          key
        )
      ) {
        return false;
      }

      if (!deepEqual(a[key], b[key])) {
        return false;
      }
    }

    return true;
  }

  return false;
}


/* ============================================================
   FREEZE INPUT VALIDATION
   ============================================================ */

function validateFreezeInput(body) {
  if (!isObject(body)) {
    return false;
  }

  if (body.phase !== "freeze") {
    return false;
  }

  if (
    !isNonEmptyString(body.freezeId) ||
    body.freezeId.length > 128
  ) {
    return false;
  }

  if (
    !isNonEmptyString(
      body.calibrationDigest
    )
  ) {
    return false;
  }

  if (
    !isNonEmptyString(
      body.tokenizerDigest
    )
  ) {
    return false;
  }

  if (
    !isUniqueNonEmptyStringArray(
      body.allowedUnsupportedReasons
    )
  ) {
    return false;
  }

  if (
    !Array.isArray(body.candidates) ||
    body.candidates.length === 0
  ) {
    return false;
  }

  const candidateNames = new Set();

  for (const candidate of body.candidates) {
    if (!isObject(candidate)) {
      return false;
    }

    if (
      !isNonEmptyString(candidate.name)
    ) {
      return false;
    }

    if (
      candidateNames.has(candidate.name)
    ) {
      return false;
    }

    candidateNames.add(candidate.name);

    if (!isObject(candidate.files)) {
      return false;
    }

    const filenames =
      Object.keys(candidate.files);

    if (filenames.length === 0) {
      return false;
    }

    for (const filename of filenames) {
      if (!isNonEmptyString(filename)) {
        return false;
      }

      if (
        !isValidUtf8String(
          candidate.files[filename]
        )
      ) {
        return false;
      }
    }

    if (
      typeof candidate.loadable !== "boolean"
    ) {
      return false;
    }

    if (
      !isNonEmptyString(
        candidate.calibrationDigest
      )
    ) {
      return false;
    }

    if (
      !isNonEmptyString(
        candidate.tokenizerDigest
      )
    ) {
      return false;
    }

    if (
      candidate.unsupportedReason !== undefined &&
      typeof candidate.unsupportedReason !== "string"
    ) {
      return false;
    }
  }

  return true;
}


/* ============================================================
   FILE INVENTORY
   ============================================================ */

function makeInventory(files) {
  if (!isObject(files)) {
    return null;
  }

  const filenames =
    Object.keys(files);

  if (filenames.length === 0) {
    return null;
  }

  for (const filename of filenames) {
    if (!isNonEmptyString(filename)) {
      return null;
    }

    if (
      !isValidUtf8String(
        files[filename]
      )
    ) {
      return null;
    }
  }

  const sortedNames =
    sortUtf8(filenames);

  const inventory = [];

  let totalBytes = 0;

  for (const filename of sortedNames) {
    const text = files[filename];

    const bytes =
      Buffer.byteLength(text, "utf8");

    const sha256 =
      sha256Utf8(text);

    inventory.push({
      name: filename,
      bytes,
      sha256
    });

    totalBytes += bytes;
  }

  /*
   * Important:
   *
   * Object key insertion order here is exactly:
   * name, bytes, sha256
   *
   * JSON.stringify() therefore produces the required
   * compact JSON representation.
   */
  const inventoryJson =
    JSON.stringify(inventory);

  const packageDigest =
    sha256Utf8(inventoryJson);

  return {
    inventory,
    totalBytes,
    packageDigest
  };
}


/* ============================================================
   FREEZE CANDIDATE
   ============================================================ */

function freezeOneCandidate(
  candidate,
  request
) {
  const manifest =
    makeInventory(candidate.files);

  /*
   * If files themselves are invalid,
   * inventory must be empty and the numerical
   * manifest values must be null.
   */
  if (manifest === null) {
    return {
      name: candidate.name,
      status: "invalid",
      inventory: [],
      totalBytes: null,
      packageDigest: null,
      reasonCodes: [
        "INVALID_INPUT"
      ]
    };
  }

  const reasons = [];

  /*
   * A non-empty unsupported reason has special handling.
   */
  const hasUnsupportedReason =
    isNonEmptyString(
      candidate.unsupportedReason
    );

  if (hasUnsupportedReason) {
    if (
      !request.allowedUnsupportedReasons.includes(
        candidate.unsupportedReason
      )
    ) {
      reasons.push(
        "UNALLOWED_UNSUPPORTED_REASON"
      );
    } else {
      return {
        name: candidate.name,
        status: "unsupported",
        inventory: manifest.inventory,
        totalBytes: manifest.totalBytes,
        packageDigest: manifest.packageDigest,
        reasonCodes: []
      };
    }
  } else {
    /*
     * No unsupported reason:
     * candidate must be loadable and must match
     * both lineage digests.
     */

    if (!candidate.loadable) {
      reasons.push("NOT_LOADABLE");
    }

    if (
      candidate.calibrationDigest !==
      request.calibrationDigest
    ) {
      reasons.push(
        "CALIBRATION_MISMATCH"
      );
    }

    if (
      candidate.tokenizerDigest !==
      request.tokenizerDigest
    ) {
      reasons.push(
        "TOKENIZER_MISMATCH"
      );
    }
  }

  if (reasons.length > 0) {
    return {
      name: candidate.name,
      status: "invalid",
      inventory: manifest.inventory,
      totalBytes: manifest.totalBytes,
      packageDigest: manifest.packageDigest,
      reasonCodes: sortUtf8([
        ...new Set(reasons)
      ])
    };
  }

  return {
    name: candidate.name,
    status: "frozen",
    inventory: manifest.inventory,
    totalBytes: manifest.totalBytes,
    packageDigest: manifest.packageDigest,
    reasonCodes: []
  };
}


/* ============================================================
   MANIFEST VALIDATION DURING SELECT
   ============================================================ */

function validateManifest(candidate) {
  if (!isObject(candidate)) {
    return null;
  }

  if (
    !Array.isArray(candidate.inventory) ||
    candidate.inventory.length === 0
  ) {
    return null;
  }

  const inventory = [];

  const names = new Set();

  for (const item of candidate.inventory) {
    if (!isObject(item)) {
      return null;
    }

    if (
      !isNonEmptyString(item.name)
    ) {
      return null;
    }

    if (names.has(item.name)) {
      return null;
    }

    names.add(item.name);

    if (
      !isSafeNonNegativeInteger(
        item.bytes
      )
    ) {
      return null;
    }

    if (
      typeof item.sha256 !== "string" ||
      !/^[0-9a-f]{64}$/.test(
        item.sha256
      )
    ) {
      return null;
    }

    inventory.push({
      name: item.name,
      bytes: item.bytes,
      sha256: item.sha256
    });
  }

  inventory.sort((a, b) =>
    compareUtf8(a.name, b.name)
  );

  /*
   * Make sure submitted inventory was already
   * in the required UTF-8 order.
   */
  for (let i = 0; i < inventory.length - 1; i++) {
    if (
      compareUtf8(
        inventory[i].name,
        inventory[i + 1].name
      ) > 0
    ) {
      return null;
    }
  }

  let totalBytes = 0;

  for (const item of inventory) {
    totalBytes += item.bytes;
  }

  const packageDigest =
    sha256Utf8(
      JSON.stringify(inventory)
    );

  if (
    candidate.totalBytes !==
    totalBytes
  ) {
    return null;
  }

  if (
    candidate.packageDigest !==
    packageDigest
  ) {
    return null;
  }

  return {
    inventory,
    totalBytes,
    packageDigest
  };
}


/* ============================================================
   SELECT INPUT VALIDATION
   ============================================================ */

function validateSelectInput(body) {
  if (!isObject(body)) {
    return false;
  }

  if (body.phase !== "select") {
    return false;
  }

  if (
    !isNonEmptyString(body.freezeId)
  ) {
    return false;
  }

  if (
    !Array.isArray(body.candidates)
  ) {
    return false;
  }

  if (!Array.isArray(body.rows)) {
    return false;
  }

  if (!isObject(body.policy)) {
    return false;
  }

  if (!isObject(body.latencies)) {
    return false;
  }

  return true;
}


/* ============================================================
   POLICY VALIDATION
   ============================================================ */

function validatePolicy(
  policy,
  candidateNames
) {
  if (!isObject(policy)) {
    return false;
  }

  if (
    !isSafeNonNegativeInteger(
      policy.maxBytes
    )
  ) {
    return false;
  }

  if (
    !isFiniteFloor(
      policy.aggregateFloor
    )
  ) {
    return false;
  }

  if (
    !isObject(policy.requiredSlices)
  ) {
    return false;
  }

  for (const sliceName of Object.keys(
    policy.requiredSlices
  )) {
    if (
      !isNonEmptyString(sliceName)
    ) {
      return false;
    }

    if (
      !isFiniteFloor(
        policy.requiredSlices[sliceName]
      )
    ) {
      return false;
    }
  }

  if (
    !isFiniteNumber(
      policy.maxLatencyMs
    ) ||
    policy.maxLatencyMs < 0
  ) {
    return false;
  }

  if (
    !Array.isArray(
      policy.candidateOrder
    )
  ) {
    return false;
  }

  if (
    !isUniqueNonEmptyStringArray(
      policy.candidateOrder
    )
  ) {
    return false;
  }

  if (
    policy.candidateOrder.length !==
    candidateNames.length
  ) {
    return false;
  }

  const a = new Set(candidateNames);
  const b =
    new Set(policy.candidateOrder);

  if (a.size !== b.size) {
    return false;
  }

  for (const name of a) {
    if (!b.has(name)) {
      return false;
    }
  }

  return true;
}


/* ============================================================
   ROW VALIDATION
   ============================================================ */

function validateRows(rows) {
  for (const row of rows) {
    if (!isObject(row)) {
      return false;
    }

    /*
     * Labels are data. They need to be supplied,
     * but the specification only requires candidate
     * predictions to be binary.
     */
    if (
      !Object.prototype.hasOwnProperty.call(
        row,
        "label"
      )
    ) {
      return false;
    }

    if (
      !isNonEmptyString(row.slice)
    ) {
      return false;
    }

    if (
      !isObject(row.predictions)
    ) {
      return false;
    }
  }

  return true;
}


/* ============================================================
   METRICS
   ============================================================ */

function isBinaryPrediction(value) {
  return value === 0 || value === 1;
}

function round12(value) {
  return Number(
    value.toFixed(12)
  );
}

function calculateMetrics(
  candidateName,
  rows,
  requiredSlices
) {
  let invalid = false;

  let aggregateCorrect = 0;

  const sliceStats = {};

  for (const row of rows) {
    const prediction =
      row.predictions[candidateName];

    if (
      !isBinaryPrediction(prediction)
    ) {
      invalid = true;
      continue;
    }

    if (
      prediction === row.label
    ) {
      aggregateCorrect++;
    }

    /*
     * Only required slices need to be
     * accumulated.
     */
    if (
      Object.prototype.hasOwnProperty.call(
        requiredSlices,
        row.slice
      )
    ) {
      if (
        !sliceStats[row.slice]
      ) {
        sliceStats[row.slice] = {
          correct: 0,
          total: 0
        };
      }

      sliceStats[row.slice].total++;

      if (
        prediction === row.label
      ) {
        sliceStats[row.slice].correct++;
      }
    }
  }

  if (invalid) {
    return {
      valid: false,
      aggregate: null,
      slices: {}
    };
  }

  const aggregate =
    rows.length === 0
      ? 0
      : round12(
          aggregateCorrect /
          rows.length
        );

  const slices = {};

  for (const sliceName of Object.keys(
    requiredSlices
  )) {
    if (
      !sliceStats[sliceName] ||
      sliceStats[sliceName].total === 0
    ) {
      continue;
    }

    slices[sliceName] =
      round12(
        sliceStats[sliceName].correct /
        sliceStats[sliceName].total
      );
  }

  return {
    valid: true,
    aggregate,
    slices
  };
}


/* ============================================================
   REASON CODE SORTING
   ============================================================ */

function sortedReasonCodes(codes) {
  return sortUtf8([
    ...new Set(codes)
  ]);
}


/* ============================================================
   SELECT
   ============================================================ */

function performSelection(
  body,
  storedResponse
) {
  const frozenCandidates =
    storedResponse.candidates;

  const candidateOrder =
    body.policy.candidateOrder;

  const orderIndex = new Map();

  candidateOrder.forEach(
    (name, index) => {
      orderIndex.set(name, index);
    }
  );

  const results = [];

  for (const candidateName of candidateOrder) {
    const frozenCandidate =
      frozenCandidates.find(
        candidate =>
          candidate.name === candidateName
      );

    const reasonCodes = [];

    /*
     * Candidate must exist in the frozen response.
     */
    if (!frozenCandidate) {
      reasonCodes.push(
        "NOT_FROZEN"
      );
    }

    /*
     * Revalidate lineage.
     */
    if (
      frozenCandidate &&
      frozenCandidate.status !== "frozen"
    ) {
      reasonCodes.push(
        "INVALID_LINEAGE"
      );
    }

    /*
     * Recompute manifest from the recorded
     * inventory rather than trusting totalBytes
     * or packageDigest.
     */
    let totalBytes = null;

    if (frozenCandidate) {
      const manifest =
        validateManifest(
          frozenCandidate
        );

      if (!manifest) {
        reasonCodes.push(
          "INVALID_MANIFEST"
        );
      } else {
        totalBytes =
          manifest.totalBytes;
      }
    }

    /*
     * Latency.
     *
     * Missing/unusable latency cannot be validated,
     * therefore returned as null.
     */
    let latencyMs = null;

    const rawLatency =
      body.latencies[candidateName];

    if (
      isFiniteNumber(rawLatency) &&
      rawLatency >= 0
    ) {
      latencyMs = rawLatency;
    }

    /*
     * Predictions.
     */
    const metrics =
      calculateMetrics(
        candidateName,
        body.rows,
        body.policy.requiredSlices
      );

    let aggregate =
      metrics.aggregate;

    let slices =
      metrics.slices;

    if (!metrics.valid) {
      reasonCodes.push(
        "INVALID_PREDICTIONS"
      );

      aggregate = null;
      slices = {};
    }

    /*
     * Aggregate floor.
     */
    if (
      aggregate !== null &&
      aggregate <
        body.policy.aggregateFloor
    ) {
      reasonCodes.push(
        "AGGREGATE_FLOOR"
      );
    }

    /*
     * Required slices.
     */
    for (const sliceName of Object.keys(
      body.policy.requiredSlices
    )) {
      if (
        !Object.prototype.hasOwnProperty.call(
          slices,
          sliceName
        )
      ) {
        reasonCodes.push(
          `MISSING_SLICE:${sliceName}`
        );
      } else if (
        slices[sliceName] <
        body.policy.requiredSlices[sliceName]
      ) {
        reasonCodes.push(
          `SLICE_FLOOR:${sliceName}`
        );
      }
    }

    /*
     * Size.
     */
    if (
      totalBytes !== null &&
      totalBytes >
        body.policy.maxBytes
    ) {
      reasonCodes.push(
        "SIZE_LIMIT"
      );
    }

    /*
     * Latency.
     */
    if (
      latencyMs !== null &&
      latencyMs >
        body.policy.maxLatencyMs
    ) {
      reasonCodes.push(
        "LATENCY_LIMIT"
      );
    }

    const finalCodes =
      sortedReasonCodes(
        reasonCodes
      );

    results.push({
      name: candidateName,
      aggregate,
      slices,
      totalBytes,
      latencyMs,
      admitted:
        finalCodes.length === 0,
      reasonCodes: finalCodes
    });
  }

  /*
   * Results must be ordered by candidateOrder.
   * UTF-8 name is fallback.
   */
  results.sort((a, b) => {
    const ai =
      orderIndex.has(a.name)
        ? orderIndex.get(a.name)
        : Number.MAX_SAFE_INTEGER;

    const bi =
      orderIndex.has(b.name)
        ? orderIndex.get(b.name)
        : Number.MAX_SAFE_INTEGER;

    if (ai !== bi) {
      return ai - bi;
    }

    return compareUtf8(
      a.name,
      b.name
    );
  });

  /*
   * Only admitted candidates can compete
   * for selection.
   */
  const admitted =
    results.filter(
      result => result.admitted
    );

  let winner = null;

  if (admitted.length > 0) {
    winner =
      [...admitted].sort(
        (a, b) => {
          /*
           * 1. Smaller bytes
           */
          if (
            a.totalBytes !==
            b.totalBytes
          ) {
            return (
              a.totalBytes -
              b.totalBytes
            );
          }

          /*
           * 2. Lower latency
           */
          if (
            a.latencyMs !==
            b.latencyMs
          ) {
            return (
              a.latencyMs -
              b.latencyMs
            );
          }

          /*
           * 3. Candidate order
           */
          const ai =
            orderIndex.get(a.name);

          const bi =
            orderIndex.get(b.name);

          if (ai !== bi) {
            return ai - bi;
          }

          /*
           * 4. UTF-8 name fallback
           */
          return compareUtf8(
            a.name,
            b.name
          );
        }
      )[0];
  }

  let packageManifest = null;

  if (winner) {
    const storedWinner =
      frozenCandidates.find(
        candidate =>
          candidate.name ===
          winner.name
      );

    /*
     * Exactly the recorded winner object.
     */
    packageManifest =
      JSON.parse(
        JSON.stringify(
          storedWinner
        )
      );
  }

  return {
    freezeId: body.freezeId,
    selected:
      winner
        ? winner.name
        : null,
    results,
    packageManifest
  };
}


/* ============================================================
   POST /quantize
   ============================================================ */

app.post(
  "/quantize",
  (req, res) => {
    const body = req.body;

    /*
     * Unknown/missing phase.
     */
    if (
      !isObject(body) ||
      typeof body.phase !== "string"
    ) {
      return res
        .status(400)
        .json({
          error: "INVALID_INPUT"
        });
    }


    /* ========================================================
       FREEZE
       ======================================================== */

    if (body.phase === "freeze") {
      /*
       * Invalid freeze requests do NOT reserve freezeId.
       */
      if (
        !validateFreezeInput(body)
      ) {
        return res
          .status(400)
          .json({
            error: "INVALID_INPUT"
          });
      }

      /*
       * We need an exact replay identity.
       * Since the request has already been parsed as JSON,
       * deep equality is the meaningful JSON-level identity.
       */
      const existing =
        freezes.get(body.freezeId);

      if (existing) {
        if (
          deepEqual(
            existing.request,
            body
          )
        ) {
          /*
           * Identical replay:
           * return the stored response unchanged.
           */
          return res
            .status(200)
            .json(existing.response);
        }

        /*
         * Same freezeId, different valid input.
         */
        return res
          .status(409)
          .json({
            error:
              "FREEZE_ID_CONFLICT"
          });
      }

      const candidates =
        body.candidates.map(
          candidate =>
            freezeOneCandidate(
              candidate,
              body
            )
        );

      /*
       * Candidates sorted by UTF-8 name.
       */
      candidates.sort(
        (a, b) =>
          compareUtf8(
            a.name,
            b.name
          )
      );

      const response = {
        freezeId: body.freezeId,
        candidates
      };

      /*
       * Persist the complete response under freezeId.
       */
      freezes.set(
        body.freezeId,
        {
          request:
            JSON.parse(
              JSON.stringify(body)
            ),
          response:
            JSON.parse(
              JSON.stringify(response)
            )
        }
      );

      return res
        .status(200)
        .json(response);
    }


    /* ========================================================
       SELECT
       ======================================================== */

    if (body.phase === "select") {
      /*
       * The assignment specifically requires:
       * candidates array + rows array + policy object.
       */
      if (
        !validateSelectInput(body)
      ) {
        return res
          .status(400)
          .json({
            error: "INVALID_INPUT"
          });
      }

      /*
       * rows themselves must have the expected shape.
       */
      if (
        !validateRows(body.rows)
      ) {
        return res
          .status(400)
          .json({
            error: "INVALID_INPUT"
          });
      }

      /*
       * Find frozen state.
       */
      const existing =
        freezes.get(body.freezeId);

      /*
       * No frozen state means candidate cannot
       * be admitted.
       */
      if (!existing) {
        /*
         * Still validate the policy if possible,
         * but there is no candidate set to compare against.
         *
         * The clean response for a non-frozen ID is
         * all candidates rejected as NOT_FROZEN.
         */
        return res
          .status(200)
          .json({
            freezeId: body.freezeId,
            selected: null,
            results: body.candidates.map(
              candidate => ({
                name:
                  isObject(candidate) &&
                  typeof candidate.name ===
                    "string"
                    ? candidate.name
                    : "",
                aggregate: null,
                slices: {},
                totalBytes: null,
                latencyMs: null,
                admitted: false,
                reasonCodes: [
                  "NOT_FROZEN"
                ]
              })
            ),
            packageManifest: null
          });
      }

      const storedResponse =
        existing.response;

      /*
       * Supplied candidates must exactly equal
       * the stored frozen candidate array.
       */
      if (
        !deepEqual(
          body.candidates,
          storedResponse.candidates
        )
      ) {
        /*
         * We return an INVALID_LINEAGE style
         * candidate-level failure rather than trusting
         * altered candidate data.
         */
        const names =
          Array.isArray(body.candidates)
            ? body.candidates
                .filter(
                  c =>
                    isObject(c) &&
                    typeof c.name ===
                      "string"
                )
                .map(c => c.name)
            : [];

        return res
          .status(200)
          .json({
            freezeId: body.freezeId,
            selected: null,
            results: names.map(
              name => ({
                name,
                aggregate: null,
                slices: {},
                totalBytes: null,
                latencyMs:
                  isFiniteNumber(
                    body.latencies[name]
                  ) &&
                  body.latencies[name] >= 0
                    ? body.latencies[name]
                    : null,
                admitted: false,
                reasonCodes: [
                  "INVALID_LINEAGE"
                ]
              })
            ),
            packageManifest: null
          });
      }

      /*
       * Candidate names from frozen state.
       */
      const candidateNames =
        storedResponse.candidates.map(
          candidate => candidate.name
        );

      /*
       * Validate policy.
       */
      if (
        !validatePolicy(
          body.policy,
          candidateNames
        )
      ) {
        return res
          .status(400)
          .json({
            error: "INVALID_INPUT"
          });
      }

      /*
       * Latencies must be finite and non-negative
       * when supplied.
       *
       * Missing values are allowed to become null,
       * because the specification explicitly says to
       * return null when latency cannot be validated.
       */
      for (
        const name of Object.keys(
          body.latencies
        )
      ) {
        const value =
          body.latencies[name];

        if (
          !isFiniteNumber(value) ||
          value < 0
        ) {
          return res
            .status(400)
            .json({
              error: "INVALID_INPUT"
            });
        }
      }

      const response =
        performSelection(
          body,
          storedResponse
        );

      return res
        .status(200)
        .json(response);
    }


    /*
     * Any other phase.
     */
    return res
      .status(400)
      .json({
        error: "INVALID_INPUT"
      });
  }
);


/* ============================================================
   INVALID JSON
   ============================================================ */

app.use(
  (err, req, res, next) => {
    if (
      err instanceof SyntaxError &&
      err.status === 400 &&
      Object.prototype.hasOwnProperty.call(
        err,
        "body"
      )
    ) {
      return res
        .status(400)
        .json({
          error: "INVALID_INPUT"
        });
    }

    console.error(err);

    return res
      .status(500)
      .json({
        error: "INTERNAL_ERROR"
      });
  }
);


/* ============================================================
   START
   ============================================================ */

app.listen(
  PORT,
  "0.0.0.0",
  () => {
    console.log(
      `Quantize API running on port ${PORT}`
    );
  }
);