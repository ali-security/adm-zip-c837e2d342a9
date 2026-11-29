"use strict";

const { expect } = require("chai");
const zlib = require("zlib");
const Zip = require("../adm-zip");
const Utils = require("../util");
const Inflater = require("../methods").Inflater;

// Regression tests for GHSA-c6fg-446q-cg94:
// the synchronous getData() path caps inflation at the entry's declared
// uncompressed size (zlib maxOutputLength), but the zlib streaming API used by
// getDataAsync() ignores maxOutputLength. A crafted archive declaring a tiny
// size could therefore still be decompressed without limit through the async
// API (readFileAsync, readAsTextAsync, extractAllToAsync, ...). The async path
// must enforce the same cap and fail instead of buffering the whole payload.

const NAME = "bomb.bin";
const DECLARED = 1024; // declared uncompressed size in both headers
const REAL = Buffer.alloc(1024 * 1024, 0x41); // real payload: 1 MiB, inflates in many chunks
const CAP_ERROR = /exceeds the declared uncompressed size/;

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

// Single DEFLATED entry whose headers declare `declared` bytes while the stream
// inflates to `content`. The CRC matches the real content, so the only thing
// that can reject the entry is the declared-size cap.
function craft(content, declared) {
    const name = Buffer.from(NAME);
    const data = zlib.deflateRawSync(content);
    const crc = Utils.crc32(content);
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(8),
        u16(0),
        u16(0x21),
        u32(crc),
        u32(data.length),
        u32(declared),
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
        u16(8),
        u16(0),
        u16(0x21),
        u32(crc),
        u32(data.length),
        u32(declared),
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

// Wrap an async callback so it fails the test if invoked more than once, and
// only finishes after a short delay so a late second invocation (e.g. from the
// stream's "end" event after the cap fired) is caught.
function once(done, check) {
    let calls = 0;
    return function () {
        calls++;
        if (calls > 1) return done(new Error("callback invoked more than once"));
        try {
            check.apply(null, arguments);
        } catch (e) {
            return done(e);
        }
        setTimeout(() => done(calls === 1 ? undefined : new Error("callback invoked more than once")), 50);
    };
}

describe("decompression bomb (async size cap) - GHSA-c6fg-446q-cg94", () => {
    describe("entry declaring fewer bytes than it inflates to", () => {
        it("Inflater.inflateAsync() fails once output exceeds the expected length", (done) => {
            const inflater = new Inflater(zlib.deflateRawSync(REAL), DECLARED);
            inflater.inflateAsync(
                once(done, (data, err) => {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(CAP_ERROR);
                    expect(data.length).to.equal(0);
                })
            );
        });

        it("entry.getDataAsync() reports an error instead of the full payload", (done) => {
            const zip = new Zip(craft(REAL, DECLARED));
            zip.getEntries()[0].getDataAsync(
                once(done, (data, err) => {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(CAP_ERROR);
                    expect(data.length).to.equal(0);
                })
            );
        });

        it("readFileAsync() reports an error instead of the full payload", (done) => {
            const zip = new Zip(craft(REAL, DECLARED));
            zip.readFileAsync(
                NAME,
                once(done, (data, err) => {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(CAP_ERROR);
                    expect(data.length).to.equal(0);
                })
            );
        });

        it("readAsTextAsync() reports an error instead of the full text", (done) => {
            const zip = new Zip(craft(REAL, DECLARED));
            zip.readAsTextAsync(
                NAME,
                once(done, (data, err) => {
                    expect(err).to.be.an("error");
                    expect(err.message).to.match(CAP_ERROR);
                    expect(data.length).to.equal(0);
                })
            );
        });
    });

    describe("legitimate entries are unaffected", () => {
        it("entry.getDataAsync() returns data exactly at the declared size", (done) => {
            const zip = new Zip(craft(REAL, REAL.length));
            zip.getEntries()[0].getDataAsync(
                once(done, (data, err) => {
                    expect(err).to.equal(undefined);
                    expect(data.equals(REAL)).to.equal(true);
                })
            );
        });

        it("round-trips a DEFLATED entry through readFileAsync()", (done) => {
            const payload = Buffer.from("adm-zip async cap regression ".repeat(4096));
            const zip = new Zip();
            zip.addFile("d.txt", payload);
            const round = new Zip(zip.toBuffer());
            round.readFileAsync(
                "d.txt",
                once(done, (data, err) => {
                    expect(err).to.equal(undefined);
                    expect(data.equals(payload)).to.equal(true);
                })
            );
        });
    });
});
