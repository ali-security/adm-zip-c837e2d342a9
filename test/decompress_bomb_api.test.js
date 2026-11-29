"use strict";

const { expect } = require("chai");
const fs = require("fs");
const pth = require("path");
const zlib = require("zlib");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util");

// Regression tests for CVE-2026-39244 across the public read/extract API.
// The uncompressed size stored in the entry headers is attacker controlled. A
// well-formed archive (valid CRC) that declares the maximum 32-bit size must be
// readable without any allocation sized from that field. Buffer.alloc is guarded
// while the API runs, so an allocation driven by the declared size fails fast
// instead of committing gigabytes of memory.

const DECLARED = 0xffffffff; // maximum value of the 32-bit size fields (~4 GB)
const ALLOC_LIMIT = 64 * 1024 * 1024;
const NAME = "bomb.txt";
const CONTENT = Buffer.from("adm-zip declared size regression\n".repeat(64));

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Single-entry archive with a correct CRC whose headers declare `DECLARED` bytes.
function craft(method) {
    const name = Buffer.from(NAME);
    const data = method === 8 ? zlib.deflateRawSync(CONTENT) : CONTENT;
    const crc = Utils.crc32(CONTENT);
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0x21),
        u32(crc),
        u32(data.length),
        u32(DECLARED),
        u16(name.length),
        u16(0),
        name,
        data
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0x21),
        u32(crc),
        u32(data.length),
        u32(DECLARED),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

// Make Buffer.alloc refuse oversized requests; returns the restore function.
function guardAlloc() {
    const original = Buffer.alloc;
    Buffer.alloc = function (size) {
        if (size > ALLOC_LIMIT) {
            throw new Error(`unbounded Buffer.alloc(${size}) from the declared entry size`);
        }
        return original.apply(this, arguments);
    };
    return () => {
        Buffer.alloc = original;
    };
}

function withGuard(fn) {
    const restore = guardAlloc();
    try {
        return fn();
    } finally {
        restore();
    }
}

describe("decompression bomb (declared size) - CVE-2026-39244 public API", () => {
    const destination = pth.join(".", "test", "xxx");

    afterEach((done) => rimraf(destination, done));

    [
        { label: "STORED", method: 0 },
        { label: "DEFLATED", method: 8 }
    ].forEach(({ label, method }) => {
        describe(`${label} entry declaring ${DECLARED} bytes`, () => {
            it("entry.getData() returns the real data", () => {
                const zip = new Zip(craft(method));
                const data = withGuard(() => zip.getEntries()[0].getData());
                expect(data.length).to.equal(CONTENT.length);
                expect(data.equals(CONTENT)).to.equal(true);
            });

            it("readFile() returns the real data", () => {
                const zip = new Zip(craft(method));
                const data = withGuard(() => zip.readFile(NAME));
                expect(data.equals(CONTENT)).to.equal(true);
            });

            it("readAsText() returns the real text", () => {
                const zip = new Zip(craft(method));
                const text = withGuard(() => zip.readAsText(NAME));
                expect(text).to.equal(CONTENT.toString("utf8"));
            });

            it("test() accepts the archive", () => {
                const zip = new Zip(craft(method));
                expect(withGuard(() => zip.test())).to.equal(true);
            });

            it("extractEntryTo() writes the real data", () => {
                const zip = new Zip(craft(method));
                withGuard(() => zip.extractEntryTo(NAME, destination, false, true));
                const written = fs.readFileSync(pth.join(destination, NAME));
                expect(written.equals(CONTENT)).to.equal(true);
            });

            it("extractAllTo() writes the real data", () => {
                const zip = new Zip(craft(method));
                withGuard(() => zip.extractAllTo(destination, true));
                const written = fs.readFileSync(pth.join(destination, NAME));
                expect(written.equals(CONTENT)).to.equal(true);
            });

            it("entry.getDataAsync() returns the real data", (done) => {
                const zip = new Zip(craft(method));
                const restore = guardAlloc();
                try {
                    zip.getEntries()[0].getDataAsync((data, err) => {
                        restore();
                        try {
                            expect(err).to.equal(undefined);
                            expect(data.equals(CONTENT)).to.equal(true);
                            done();
                        } catch (e) {
                            done(e);
                        }
                    });
                } catch (e) {
                    restore();
                    done(e);
                }
            });

            it("extractAllToAsync() writes the real data", (done) => {
                const zip = new Zip(craft(method));
                const restore = guardAlloc();
                try {
                    zip.extractAllToAsync(destination, true, false, (err) => {
                        restore();
                        try {
                            expect(err).to.equal(undefined);
                            const written = fs.readFileSync(pth.join(destination, NAME));
                            expect(written.equals(CONTENT)).to.equal(true);
                            done();
                        } catch (e) {
                            done(e);
                        }
                    });
                } catch (e) {
                    restore();
                    done(e);
                }
            });
        });
    });
});
