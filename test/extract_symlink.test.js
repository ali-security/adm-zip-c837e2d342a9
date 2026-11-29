"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");

// Regression tests for CVE-2026-76845 (symlink attack):
// sanitize() only proves that an entry's textual path stays inside the
// extraction root. A symlink that already exists inside the root (planted by an
// attacker, or left behind by an earlier extraction) is followed by
// open()/mkdir(), so entries were written outside the root. Extraction must
// refuse to write through such a symlink, for every extraction API.

const IN_THE_WAY = /There is a file in the way/;

// Directory links are created as junctions so Windows needs no extra privilege
// (POSIX ignores the type). Skip when the platform refuses to create the link.
function link(ctx, target, path, isDir) {
    try {
        fs.symlinkSync(target, path, isDir ? "junction" : "file");
    } catch (e) {
        if (e.code === "EPERM" || e.code === "EACCES" || e.code === "ENOSYS") ctx.skip();
        throw e;
    }
}

function archive(entries) {
    const zip = new Zip();
    for (const name of Object.keys(entries)) {
        zip.addFile(name, entries[name] === null ? null : Buffer.from(entries[name]));
    }
    return new Zip(zip.toBuffer());
}

describe("extraction through a pre-existing symlink (CVE-2026-76845)", () => {
    let base, root, outside;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        root = pth.join(base, "root");
        outside = pth.join(base, "outside");
        fs.mkdirSync(root);
        fs.mkdirSync(outside);
    });

    afterEach((done) => rimraf(base, done));

    describe("extractAllTo", () => {
        it("refuses to write a file through a symlinked directory", function () {
            link(this, outside, pth.join(root, "evil"), true);
            const zip = archive({ "evil/pwned.txt": "pwned" });

            expect(() => zip.extractAllTo(root, true)).to.throw(IN_THE_WAY);
            expect(fs.readdirSync(outside)).to.deep.equal([]);
        });

        it("refuses to create a directory through a symlinked directory", function () {
            link(this, outside, pth.join(root, "evil"), true);
            const zip = archive({ "evil/sub/": null });

            expect(() => zip.extractAllTo(root, true)).to.throw(IN_THE_WAY);
            expect(fs.readdirSync(outside)).to.deep.equal([]);
        });

        it("refuses to overwrite a file through a symlink", function () {
            const victim = pth.join(outside, "victim.txt");
            fs.writeFileSync(victim, "original");
            link(this, victim, pth.join(root, "victim.txt"), false);
            const zip = archive({ "victim.txt": "pwned" });

            expect(() => zip.extractAllTo(root, true)).to.throw(IN_THE_WAY);
            expect(fs.readFileSync(victim, "utf8")).to.equal("original");
        });

        it("refuses to create a file through a dangling symlink", function () {
            link(this, pth.join(outside, "created.txt"), pth.join(root, "dangling.txt"), false);
            const zip = archive({ "dangling.txt": "pwned" });

            expect(() => zip.extractAllTo(root, false)).to.throw(IN_THE_WAY);
            expect(fs.readdirSync(outside)).to.deep.equal([]);
        });

        it("still extracts into a root that is itself reached through a symlink", function () {
            const alias = pth.join(base, "alias");
            link(this, root, alias, true);
            const zip = archive({ "dir/": null, "dir/file.txt": "content" });

            zip.extractAllTo(alias, true);
            expect(fs.readFileSync(pth.join(root, "dir", "file.txt"), "utf8")).to.equal("content");
        });
    });

    describe("extractEntryTo", () => {
        it("refuses to write a single entry through a symlinked directory", function () {
            link(this, outside, pth.join(root, "evil"), true);
            const zip = archive({ "evil/pwned.txt": "pwned" });

            expect(() => zip.extractEntryTo("evil/pwned.txt", root, true, true)).to.throw(IN_THE_WAY);
            expect(fs.readdirSync(outside)).to.deep.equal([]);
        });

        it("refuses to write directory children through a symlinked directory", function () {
            link(this, outside, pth.join(root, "evil"), true);
            const zip = archive({ "evil/": null, "evil/pwned.txt": "pwned" });

            expect(() => zip.extractEntryTo("evil/", root, true, true)).to.throw(IN_THE_WAY);
            expect(fs.readdirSync(outside)).to.deep.equal([]);
        });
    });

    describe("extractAllToAsync", () => {
        it("refuses to write a file through a symlinked directory", function () {
            link(this, outside, pth.join(root, "evil"), true);
            const zip = archive({ "evil/pwned.txt": "pwned" });

            return zip.extractAllToAsync(root, true, false).then(
                () => {
                    throw new Error("extraction through a symlink must fail");
                },
                (err) => {
                    expect(err.message).to.match(IN_THE_WAY);
                    expect(fs.readdirSync(outside)).to.deep.equal([]);
                }
            );
        });

        it("refuses to create a directory through a symlinked directory", function () {
            link(this, outside, pth.join(root, "evil"), true);
            const zip = archive({ "evil/sub/": null });

            return zip.extractAllToAsync(root, true, false).then(
                () => {
                    throw new Error("extraction through a symlink must fail");
                },
                () => {
                    expect(fs.readdirSync(outside)).to.deep.equal([]);
                }
            );
        });
    });
});
