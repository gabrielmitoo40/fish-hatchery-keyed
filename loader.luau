-- Fish Hatchery - keyed public loader (encrypted payload, single loadstring entry).
-- Fetches an encrypted blob from a public GitHub raw URL, decrypts it in-memory
-- (ChaCha20) and runs the keyed Fish Hatchery bundle. The license key gate still
-- runs inside the bundle against the auth server.
-- Payload: https://raw.githubusercontent.com/gabrielmitoo40/fish-hatchery-keyed/main/payload.txt
-- Bundle: 510981 bytes, sha256 da3268a0c72e8ce16959b0b8a6055d28258bb8b2c912345a5bda126f1d0c0433, fnv1a32 ae128a45

local PAYLOAD_URL = "https://raw.githubusercontent.com/gabrielmitoo40/fish-hatchery-keyed/main/payload.txt"
local EXPECTED_BYTES = 510981
local EXPECTED_FNV = "ae128a45"
local KEY = { 247, 130, 81, 221, 242, 31, 152, 125, 0, 20, 92, 169, 195, 229, 2, 7, 39, 135, 104, 142, 128, 192, 7, 205, 165, 24, 169, 111, 155, 250, 100, 255 }
local NONCE = { 29, 21, 71, 137, 63, 233, 229, 223, 138, 238, 131, 252 }

local function fail(msg)
    error("[FishHatcheryLoad] " .. tostring(msg), 0)
end

local GENV = (type(getgenv) == "function" and getgenv()) or _G

local function fetch_payload()
    local request_fn = nil
    if type(request) == "function" then
        request_fn = request
    elseif type(http_request) == "function" then
        request_fn = http_request
    elseif type(syn) == "table" and type(syn.request) == "function" then
        request_fn = syn.request
    end
    if type(request_fn) == "function" then
        local ok, res = pcall(request_fn, { Url = PAYLOAD_URL, Method = "GET" })
        if not ok then fail("payload request failed: " .. tostring(res)) end
        if type(res) ~= "table" then fail("payload request returned " .. type(res)) end
        local status = tonumber(res.StatusCode or res.Status or res.status or res.statusCode or 0) or 0
        if status ~= 200 then fail("payload HTTP " .. tostring(status)) end
        local body = res.Body or res.body
        if type(body) ~= "string" or #body == 0 then fail("payload body is empty") end
        return body
    end
    local ok, body = pcall(function()
        return game:HttpGet(PAYLOAD_URL, true)
    end)
    if not ok then fail("payload fetch failed: " .. tostring(body)) end
    if type(body) ~= "string" or #body == 0 then fail("payload body is empty") end
    return body
end

-- Base64 decode (standard alphabet, ignores whitespace and '=' padding).
local B64 = {}
do
    local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for i = 1, #alphabet do
        B64[string.byte(alphabet, i)] = i - 1
    end
end

local function b64decode(s)
    local out = {}
    local nout = 0
    local acc, bits = 0, 0
    local len = #s
    for i = 1, len do
        local b = string.byte(s, i)
        if b == 61 then break end
        local v = B64[b]
        if v ~= nil then
            acc = acc * 64 + v
            bits = bits + 6
            if bits >= 8 then
                bits = bits - 8
                local div = 2 ^ bits
                local byte = math.floor(acc / div)
                acc = acc - byte * div
                nout = nout + 1
                out[nout] = string.char(byte)
            end
        end
    end
    return table.concat(out)
end

-- ChaCha20 (RFC 8439) block function + stream XOR, counter starts at 1.
local U32 = 4294967296
local function rotl(x, n)
    return bit32.bor(bit32.lshift(x, n), bit32.rshift(x, 32 - n))
end

local function quarter(s, a, b, c, d)
    local sa, sb, sc, sd = s[a], s[b], s[c], s[d]
    sa = (sa + sb) % U32
    sd = rotl(bit32.bxor(sd, sa), 16)
    sc = (sc + sd) % U32
    sb = rotl(bit32.bxor(sb, sc), 12)
    sa = (sa + sb) % U32
    sd = rotl(bit32.bxor(sd, sa), 8)
    sc = (sc + sd) % U32
    sb = rotl(bit32.bxor(sb, sc), 7)
    s[a], s[b], s[c], s[d] = sa, sb, sc, sd
end

local function words_from_bytes(t)
    local out = {}
    for i = 1, #t, 4 do
        out[#out + 1] = t[i] + t[i + 1] * 256 + t[i + 2] * 65536 + t[i + 3] * 16777216
    end
    return out
end

local KEY_WORDS = words_from_bytes(KEY)
local NONCE_WORDS = words_from_bytes(NONCE)

local function chacha_xor(data)
    local n = #data
    local out = {}
    local nout = 0
    local offset = 1
    local counter = 1
    local k1, k2, k3, k4, k5, k6, k7, k8 = KEY_WORDS[1], KEY_WORDS[2], KEY_WORDS[3], KEY_WORDS[4], KEY_WORDS[5], KEY_WORDS[6], KEY_WORDS[7], KEY_WORDS[8]
    local n1, n2, n3 = NONCE_WORDS[1], NONCE_WORDS[2], NONCE_WORDS[3]
    while offset <= n do
        local init = {
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
            k1, k2, k3, k4, k5, k6, k7, k8,
            counter % U32, n1, n2, n3,
        }
        local w = {}
        for i = 1, 16 do w[i] = init[i] end
        for _ = 1, 10 do
            quarter(w, 1, 5, 9, 13)
            quarter(w, 2, 6, 10, 14)
            quarter(w, 3, 7, 11, 15)
            quarter(w, 4, 8, 12, 16)
            quarter(w, 1, 6, 11, 16)
            quarter(w, 2, 7, 12, 13)
            quarter(w, 3, 8, 9, 14)
            quarter(w, 4, 5, 10, 15)
        end
        local ks = {}
        for i = 1, 16 do
            local x = (w[i] + init[i]) % U32
            local b0 = x % 256
            x = (x - b0) / 256
            local b1 = x % 256
            x = (x - b1) / 256
            local b2 = x % 256
            x = (x - b2) / 256
            local b3 = x % 256
            ks[#ks + 1] = string.char(b0, b1, b2, b3)
        end
        local block = table.concat(ks)
        local remaining = n - offset + 1
        local count = remaining < 64 and remaining or 64
        local plain = {}
        for j = 1, count do
            plain[j] = string.char(bit32.bxor(string.byte(data, offset + j - 1), string.byte(block, j)))
        end
        nout = nout + 1
        out[nout] = table.concat(plain)
        offset = offset + 64
        counter = counter + 1
    end
    return table.concat(out)
end

local function fnv1a32(s)
    local h = 2166136261
    for i = 1, #s do
        h = bit32.bxor(h, string.byte(s, i))
        local lo = h % 65536
        local hi = (h - lo) / 65536
        h = ((lo * 16777619) % 4294967296 + ((hi * 16777619) % 65536) * 65536) % 4294967296
    end
    return h
end

local body = fetch_payload()
local ciphertext = b64decode(body)
if #ciphertext ~= EXPECTED_BYTES then
    fail("payload size mismatch: got " .. tostring(#ciphertext) .. ", expected " .. tostring(EXPECTED_BYTES))
end
local source = chacha_xor(ciphertext)
local got_fnv = string.format("%08x", fnv1a32(source))
if got_fnv ~= EXPECTED_FNV then
    fail("payload checksum mismatch: got " .. got_fnv .. ", expected " .. EXPECTED_FNV)
end
local compiler = loadstring or load
if type(compiler) ~= "function" then fail("executor is missing loadstring/load") end
local fn, cerr = compiler(source, "@FishHatcheryKeyed")
if type(fn) ~= "function" then fail("bundle compile failed: " .. tostring(cerr)) end
local ok, err = pcall(fn)
if not ok then fail("bundle failed: " .. tostring(err)) end
