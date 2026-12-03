
const $ = s => document.querySelector(s);

function show(sel, msg, ok = true) {
    const e = $(sel);
    e.textContent = typeof msg === 'string'
        ? msg
        : JSON.stringify(msg, null, 2);

    e.className = 'out ' + (ok ? 'ok' : 'err');
}

// Calls a FastAPI backend.
// Returns {ok, status, data}; never throws.
async function api(base, path, o = {}) {
    const u = new URL(base.replace(/\/$/, '') + path);

    for (const [k, v] of Object.entries(o.params || {})) {
        u.searchParams.set(k, v);
    }

    const init = {
        method: o.method || 'GET',
        headers: { ...(o.headers || {}) }
    };

    if (o.body !== undefined) {
        init.headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(o.body);
    }

    // Multipart upload: let the browser set the Content-Type boundary.
    if (o.form) {
        init.body = o.form;
    }

    try {
        const r = await fetch(u, init);

        // Read the response body only once.
        const raw = await r.text();

        let d = null;

        if (raw) {
            try {
                d = JSON.parse(raw);
            } catch {
                d = raw;
            }
        }

        return {
            ok: r.ok,
            status: r.status,
            data: d
        };

    } catch (e) {
        return {
            ok: false,
            status: 0,
            data: `Cannot reach ${u.origin}. Check that the server is running and CORS is enabled.`
        };
    }
}

// Shows an API result in an output box.
function report(sel, res) {
    const detail = res.data?.detail;

    show(
        sel,
        detail !== undefined && !res.ok
            ? `${res.status}: ${
                typeof detail === 'string'
                    ? detail
                    : JSON.stringify(detail)
              }`
            : res.data,
        res.ok
    );
}

function parseX(sel) {
    try {
        const x = JSON.parse($(sel).value);
        if (!Array.isArray(x)) throw 0;
        return x;
    } catch {
        return null;
    }
}
