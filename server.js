const express = require("express");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: "20mb" }));

// Stateful freeze storage
const freezes = new Map();

/* ============================================================
   HELPERS
   ============================================================ */

function isObject(v) {
    return v !== null &&
        typeof v === "object" &&
        !Array.isArray(v);
}

function nonEmptyString(v) {
    return typeof v === "string" && v.length > 0;
}

function finiteNumber(v) {
    return typeof v === "number" && Number.isFinite(v);
}

function safeNonNegativeInteger(v) {
    return typeof v === "number" &&
        Number.isSafeInteger(v) &&
        v >= 0;
}

function floorValue(v) {
    return finiteNumber(v) && v >= 0 && v <= 1;
}

function validUtf8String(v) {
    if (typeof v !== "string") return false;

    for (let i = 0; i < v.length; i++) {
        const c = v.charCodeAt(i);

        if (c >= 0xD800 && c <= 0xDBFF) {
            if (i + 1 >= v.length) return false;

            const n = v.charCodeAt(i + 1);

            if (n < 0xDC00 || n > 0xDFFF) {
                return false;
            }

            i++;
        } else if (c >= 0xDC00 && c <= 0xDFFF) {
            return false;
        }
    }

    return true;
}

function utf8Compare(a, b) {
    const x = Buffer.from(a, "utf8");
    const y = Buffer.from(b, "utf8");

    const n = Math.min(x.length, y.length);

    for (let i = 0; i < n; i++) {
        if (x[i] !== y[i]) {
            return x[i] - y[i];
        }
    }

    return x.length - y.length;
}

function sha256String(value) {
    return crypto
        .createHash("sha256")
        .update(Buffer.from(value, "utf8"))
        .digest("hex");
}

function uniqueStrings(arr) {
    if (!Array.isArray(arr)) return false;

    const seen = new Set();

    for (const x of arr) {
        if (!nonEmptyString(x)) return false;
        if (seen.has(x)) return false;
        seen.add(x);
    }

    return true;
}

function deepEqual(a, b) {
    if (a === b) return true;

    if (
        typeof a !== typeof b ||
        a === null ||
        b === null
    ) {
        return false;
    }

    if (Array.isArray(a)) {
        if (!Array.isArray(b)) return false;
        if (a.length !== b.length) return false;

        for (let i = 0; i < a.length; i++) {
            if (!deepEqual(a[i], b[i])) return false;
        }

        return true;
    }

    if (isObject(a)) {
        if (!isObject(b)) return false;

        const ak = Object.keys(a);
        const bk = Object.keys(b);

        if (ak.length !== bk.length) return false;

        for (const k of ak) {
            if (!Object.prototype.hasOwnProperty.call(b, k)) {
                return false;
            }

            if (!deepEqual(a[k], b[k])) {
                return false;
            }
        }

        return true;
    }

    return false;
}

/* ============================================================
   INVENTORY
   ============================================================ */

function buildInventory(files) {
    if (!isObject(files)) return null;

    const names = Object.keys(files);

    if (names.length === 0) return null;

    for (const name of names) {
        if (!nonEmptyString(name)) return null;

        if (!validUtf8String(files[name])) {
            return null;
        }
    }

    names.sort(utf8Compare);

    const inventory = [];
    let totalBytes = 0;

    for (const name of names) {
        const value = files[name];

        const bytes = Buffer.byteLength(
            value,
            "utf8"
        );

        const sha256 = sha256String(value);

        inventory.push({
            name: name,
            bytes: bytes,
            sha256: sha256
        });

        totalBytes += bytes;
    }

    const packageDigest = sha256String(
        JSON.stringify(inventory)
    );

    return {
        inventory,
        totalBytes,
        packageDigest
    };
}

/* ============================================================
   FREEZE VALIDATION
   ============================================================ */

function validFreezeInput(body) {
    if (!isObject(body)) return false;

    if (body.phase !== "freeze") return false;

    if (
        !nonEmptyString(body.freezeId) ||
        body.freezeId.length > 128
    ) {
        return false;
    }

    if (!nonEmptyString(body.calibrationDigest)) {
        return false;
    }

    if (!nonEmptyString(body.tokenizerDigest)) {
        return false;
    }

    if (!uniqueStrings(body.allowedUnsupportedReasons)) {
        return false;
    }

    if (
        !Array.isArray(body.candidates) ||
        body.candidates.length === 0
    ) {
        return false;
    }

    const names = new Set();

    for (const c of body.candidates) {
        if (!isObject(c)) return false;

        if (!nonEmptyString(c.name)) return false;

        if (names.has(c.name)) return false;
        names.add(c.name);

        if (!isObject(c.files)) return false;

        if (Object.keys(c.files).length === 0) {
            return false;
        }

        for (const filename of Object.keys(c.files)) {
            if (!nonEmptyString(filename)) {
                return false;
            }

            if (!validUtf8String(c.files[filename])) {
                return false;
            }
        }

        if (typeof c.loadable !== "boolean") {
            return false;
        }

        if (!nonEmptyString(c.calibrationDigest)) {
            return false;
        }

        if (!nonEmptyString(c.tokenizerDigest)) {
            return false;
        }

        // unsupportedReason is optional.
        // If supplied, it must be a string.
        if (
            c.unsupportedReason !== undefined &&
            typeof c.unsupportedReason !== "string"
        ) {
            return false;
        }
    }

    return true;
}

/* ============================================================
   FREEZE CANDIDATE
   ============================================================ */

function freezeCandidate(c, request) {
    const manifest = buildInventory(c.files);

    if (!manifest) {
        return {
            name: c.name,
            status: "invalid",
            inventory: [],
            totalBytes: null,
            packageDigest: null,
            reasonCodes: ["INVALID_INPUT"]
        };
    }

    const reasons = [];

    const hasReason =
        typeof c.unsupportedReason === "string" &&
        c.unsupportedReason.length > 0;

    if (hasReason) {
        if (
            !request.allowedUnsupportedReasons.includes(
                c.unsupportedReason
            )
        ) {
            reasons.push(
                "UNALLOWED_UNSUPPORTED_REASON"
            );
        } else {
            return {
                name: c.name,
                status: "unsupported",
                inventory: manifest.inventory,
                totalBytes: manifest.totalBytes,
                packageDigest: manifest.packageDigest,
                reasonCodes: []
            };
        }
    } else {
        if (!c.loadable) {
            reasons.push("NOT_LOADABLE");
        }

        if (
            c.calibrationDigest !==
            request.calibrationDigest
        ) {
            reasons.push("CALIBRATION_MISMATCH");
        }

        if (
            c.tokenizerDigest !==
            request.tokenizerDigest
        ) {
            reasons.push("TOKENIZER_MISMATCH");
        }
    }

    if (reasons.length > 0) {
        reasons.sort(utf8Compare);

        return {
            name: c.name,
            status: "invalid",
            inventory: manifest.inventory,
            totalBytes: manifest.totalBytes,
            packageDigest: manifest.packageDigest,
            reasonCodes: [...new Set(reasons)]
        };
    }

    return {
        name: c.name,
        status: "frozen",
        inventory: manifest.inventory,
        totalBytes: manifest.totalBytes,
        packageDigest: manifest.packageDigest,
        reasonCodes: []
    };
}

/* ============================================================
   MANIFEST RECOMPUTATION
   ============================================================ */

function recomputeManifest(candidate) {
    if (!isObject(candidate)) return null;

    if (!Array.isArray(candidate.inventory)) {
        return null;
    }

    if (candidate.inventory.length === 0) {
        return null;
    }

    const inventory = [];
    const names = new Set();

    for (const item of candidate.inventory) {
        if (!isObject(item)) return null;

        if (!nonEmptyString(item.name)) {
            return null;
        }

        if (names.has(item.name)) {
            return null;
        }

        names.add(item.name);

        if (!safeNonNegativeInteger(item.bytes)) {
            return null;
        }

        if (
            typeof item.sha256 !== "string" ||
            !/^[0-9a-f]{64}$/.test(item.sha256)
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
        utf8Compare(a.name, b.name)
    );

    let totalBytes = 0;

    for (const item of inventory) {
        totalBytes += item.bytes;
    }

    const packageDigest = sha256String(
        JSON.stringify(inventory)
    );

    return {
        inventory,
        totalBytes,
        packageDigest
    };
}

/* ============================================================
   POLICY
   ============================================================ */

function validPolicy(policy, names) {
    if (!isObject(policy)) return false;

    if (!safeNonNegativeInteger(policy.maxBytes)) {
        return false;
    }

    if (!floorValue(policy.aggregateFloor)) {
        return false;
    }

    if (!isObject(policy.requiredSlices)) {
        return false;
    }

    for (const name of Object.keys(policy.requiredSlices)) {
        if (!nonEmptyString(name)) return false;

        if (!floorValue(policy.requiredSlices[name])) {
            return false;
        }
    }

    if (
        !finiteNumber(policy.maxLatencyMs) ||
        policy.maxLatencyMs < 0
    ) {
        return false;
    }

    if (!uniqueStrings(policy.candidateOrder)) {
        return false;
    }

    if (
        policy.candidateOrder.length !==
        names.length
    ) {
        return false;
    }

    const setA = new Set(names);
    const setB = new Set(policy.candidateOrder);

    if (setA.size !== setB.size) return false;

    for (const name of setA) {
        if (!setB.has(name)) return false;
    }

    return true;
}

/* ============================================================
   PREDICTIONS
   ============================================================ */

function calculateMetrics(
    name,
    rows,
    requiredSlices
) {
    let invalid = false;
    let correct = 0;

    const sliceData = {};

    for (const row of rows) {
        if (!isObject(row)) {
            invalid = true;
            continue;
        }

        const prediction =
            isObject(row.predictions)
                ? row.predictions[name]
                : undefined;

        if (
            prediction !== 0 &&
            prediction !== 1
        ) {
            invalid = true;
            continue;
        }

        if (prediction === row.label) {
            correct++;
        }

        if (
            Object.prototype.hasOwnProperty.call(
                requiredSlices,
                row.slice
            )
        ) {
            if (!sliceData[row.slice]) {
                sliceData[row.slice] = {
                    correct: 0,
                    total: 0
                };
            }

            sliceData[row.slice].total++;

            if (prediction === row.label) {
                sliceData[row.slice].correct++;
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
            : Number(
                (correct / rows.length)
                    .toFixed(12)
            );

    const slices = {};

    for (
        const sliceName of Object.keys(
            requiredSlices
        )
    ) {
        if (
            sliceData[sliceName] &&
            sliceData[sliceName].total > 0
        ) {
            slices[sliceName] =
                Number(
                    (
                        sliceData[sliceName].correct /
                        sliceData[sliceName].total
                    ).toFixed(12)
                );
        }
    }

    return {
        valid: true,
        aggregate,
        slices
    };
}

/* ============================================================
   SELECT
   ============================================================ */

function selectCandidate(
    body,
    frozenResponse
) {
    const frozen =
        frozenResponse.candidates;

    const order =
        body.policy.candidateOrder;

    const orderIndex = new Map();

    order.forEach((name, i) => {
        orderIndex.set(name, i);
    });

    const results = [];

    for (const name of order) {
        const candidate =
            frozen.find(c => c.name === name);

        const codes = [];

        if (!candidate) {
            codes.push("NOT_FROZEN");
        }

        if (
            candidate &&
            candidate.status !== "frozen"
        ) {
            codes.push("INVALID_LINEAGE");
        }

        let totalBytes = null;

        if (candidate) {
            const manifest =
                recomputeManifest(candidate);

            if (!manifest) {
                codes.push("INVALID_MANIFEST");
            } else {
                /*
                 * Recomputed value, never trusted value.
                 */
                totalBytes =
                    manifest.totalBytes;

                if (
                    candidate.totalBytes !==
                    manifest.totalBytes ||
                    candidate.packageDigest !==
                    manifest.packageDigest
                ) {
                    codes.push("INVALID_MANIFEST");
                }
            }
        }

        /*
         * Missing latency is allowed.
         */
        let latencyMs = null;

        if (
            isObject(body.latencies) &&
            finiteNumber(body.latencies[name]) &&
            body.latencies[name] >= 0
        ) {
            latencyMs = body.latencies[name];
        }

        const metrics =
            calculateMetrics(
                name,
                body.rows,
                body.policy.requiredSlices
            );

        let aggregate = metrics.aggregate;
        let slices = metrics.slices;

        if (!metrics.valid) {
            codes.push("INVALID_PREDICTIONS");
            aggregate = null;
            slices = {};
        }

        if (
            aggregate !== null &&
            aggregate <
            body.policy.aggregateFloor
        ) {
            codes.push("AGGREGATE_FLOOR");
        }

        for (
            const sliceName of Object.keys(
                body.policy.requiredSlices
            )
        ) {
            if (
                !Object.prototype.hasOwnProperty.call(
                    slices,
                    sliceName
                )
            ) {
                codes.push(
                    `MISSING_SLICE:${sliceName}`
                );
            } else if (
                slices[sliceName] <
                body.policy.requiredSlices[sliceName]
            ) {
                codes.push(
                    `SLICE_FLOOR:${sliceName}`
                );
            }
        }

        if (
            totalBytes !== null &&
            totalBytes >
            body.policy.maxBytes
        ) {
            codes.push("SIZE_LIMIT");
        }

        if (
            latencyMs !== null &&
            latencyMs >
            body.policy.maxLatencyMs
        ) {
            codes.push("LATENCY_LIMIT");
        }

        codes.sort(utf8Compare);

        results.push({
            name,
            aggregate,
            slices,
            totalBytes,
            latencyMs,
            admitted:
                codes.length === 0,
            reasonCodes: [
                ...new Set(codes)
            ]
        });
    }

    /*
     * CandidateOrder determines result ordering.
     */
    results.sort((a, b) => {
        const ai = orderIndex.has(a.name)
            ? orderIndex.get(a.name)
            : Number.MAX_SAFE_INTEGER;

        const bi = orderIndex.has(b.name)
            ? orderIndex.get(b.name)
            : Number.MAX_SAFE_INTEGER;

        if (ai !== bi) return ai - bi;

        return utf8Compare(a.name, b.name);
    });

    const admitted =
        results.filter(r => r.admitted);

    let winner = null;

    if (admitted.length > 0) {
        admitted.sort((a, b) => {
            if (a.totalBytes !== b.totalBytes) {
                return a.totalBytes - b.totalBytes;
            }

            if (a.latencyMs !== b.latencyMs) {
                return a.latencyMs - b.latencyMs;
            }

            const ai = orderIndex.get(a.name);
            const bi = orderIndex.get(b.name);

            if (ai !== bi) return ai - bi;

            return utf8Compare(a.name, b.name);
        });

        winner = admitted[0];
    }

    let packageManifest = null;

    if (winner) {
        packageManifest =
            JSON.parse(
                JSON.stringify(
                    frozen.find(
                        c =>
                            c.name ===
                            winner.name
                    )
                )
            );
    }

    return {
        freezeId: body.freezeId,
        selected:
            winner ? winner.name : null,
        results,
        packageManifest
    };
}

/* ============================================================
   POST /quantize
   ============================================================ */

app.post("/quantize", (req, res) => {
    const body = req.body;

    /*
     * Missing/unknown phase.
     */
    if (
        !isObject(body) ||
        typeof body.phase !== "string"
    ) {
        return res.status(400).json({
            error: "INVALID_INPUT"
        });
    }

    /* ===================== FREEZE ===================== */

    if (body.phase === "freeze") {
        if (!validFreezeInput(body)) {
            return res.status(400).json({
                error: "INVALID_INPUT"
            });
        }

        const existing =
            freezes.get(body.freezeId);

        if (existing) {
            if (
                deepEqual(
                    existing.request,
                    body
                )
            ) {
                return res
                    .status(200)
                    .json(existing.response);
            }

            return res.status(409).json({
                error:
                    "FREEZE_ID_CONFLICT"
            });
        }

        const candidates =
            body.candidates
                .map(c =>
                    freezeCandidate(
                        c,
                        body
                    )
                )
                .sort((a, b) =>
                    utf8Compare(
                        a.name,
                        b.name
                    )
                );

        const response = {
            freezeId: body.freezeId,
            candidates
        };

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

        return res.status(200).json(response);
    }

    /* ===================== SELECT ===================== */

    if (body.phase === "select") {
        /*
         * According to the specification,
         * select requires candidates, rows and policy.
         *
         * Latencies are allowed to be absent because
         * an unvalidated latency must be returned as null.
         */
        if (
            !Array.isArray(body.candidates) ||
            !Array.isArray(body.rows) ||
            !isObject(body.policy) ||
            !nonEmptyString(body.freezeId)
        ) {
            return res.status(400).json({
                error: "INVALID_INPUT"
            });
        }

        const stored =
            freezes.get(body.freezeId);

        /*
         * Unknown freeze.
         */
        if (!stored) {
            const names =
                body.candidates
                    .filter(
                        c =>
                            isObject(c) &&
                            typeof c.name ===
                                "string"
                    )
                    .map(c => c.name);

            return res.status(200).json({
                freezeId: body.freezeId,
                selected: null,
                results: names.map(name => ({
                    name,
                    aggregate: null,
                    slices: {},
                    totalBytes: null,
                    latencyMs:
                        isObject(body.latencies) &&
                        finiteNumber(
                            body.latencies[name]
                        ) &&
                        body.latencies[name] >= 0
                            ? body.latencies[name]
                            : null,
                    admitted: false,
                    reasonCodes: [
                        "NOT_FROZEN"
                    ]
                })),
                packageManifest: null
            });
        }

        const frozenCandidates =
            stored.response.candidates;

        /*
         * Candidate array must exactly match
         * stored frozen candidates.
         */
        if (
            !deepEqual(
                body.candidates,
                frozenCandidates
            )
        ) {
            const names =
                body.candidates
                    .filter(
                        c =>
                            isObject(c) &&
                            typeof c.name ===
                                "string"
                    )
                    .map(c => c.name);

            return res.status(200).json({
                freezeId: body.freezeId,
                selected: null,
                results: names.map(name => ({
                    name,
                    aggregate: null,
                    slices: {},
                    totalBytes: null,
                    latencyMs:
                        isObject(body.latencies) &&
                        finiteNumber(
                            body.latencies[name]
                        ) &&
                        body.latencies[name] >= 0
                            ? body.latencies[name]
                            : null,
                    admitted: false,
                    reasonCodes: [
                        "INVALID_LINEAGE"
                    ]
                })),
                packageManifest: null
            });
        }

        const names =
            frozenCandidates.map(
                c => c.name
            );

        if (
            !validPolicy(
                body.policy,
                names
            )
        ) {
            return res.status(400).json({
                error: "INVALID_INPUT"
            });
        }

        /*
         * Validate rows structurally.
         */
        for (const row of body.rows) {
            if (!isObject(row)) {
                return res.status(400).json({
                    error: "INVALID_INPUT"
                });
            }

            if (
                !Object.prototype.hasOwnProperty.call(
                    row,
                    "label"
                )
            ) {
                return res.status(400).json({
                    error: "INVALID_INPUT"
                });
            }

            if (!nonEmptyString(row.slice)) {
                return res.status(400).json({
                    error: "INVALID_INPUT"
                });
            }

            if (!isObject(row.predictions)) {
                return res.status(400).json({
                    error: "INVALID_INPUT"
                });
            }
        }

        /*
         * Latencies are optional.
         * If supplied, validate values that exist.
         */
        if (body.latencies !== undefined) {
            if (!isObject(body.latencies)) {
                return res.status(400).json({
                    error: "INVALID_INPUT"
                });
            }

            for (
                const key of Object.keys(
                    body.latencies
                )
            ) {
                const value =
                    body.latencies[key];

                if (
                    !finiteNumber(value) ||
                    value < 0
                ) {
                    return res.status(400).json({
                        error: "INVALID_INPUT"
                    });
                }
            }
        }

        return res.status(200).json(
            selectCandidate(
                body,
                stored.response
            )
        );
    }

    return res.status(400).json({
        error: "INVALID_INPUT"
    });
});

/* ============================================================
   INVALID JSON
   ============================================================ */

app.use((err, req, res, next) => {
    if (
        err instanceof SyntaxError &&
        err.status === 400
    ) {
        return res.status(400).json({
            error: "INVALID_INPUT"
        });
    }

    console.error(err);

    return res.status(500).json({
        error: "INTERNAL_ERROR"
    });
});

app.listen(PORT, "0.0.0.0", () => {
    console.log(
        `Quantize API running on port ${PORT}`
    );
});