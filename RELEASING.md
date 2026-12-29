# Releasing

## Publishing the repository for the first time

1. On GitHub, open **Settings → Emails** and turn on **Keep my email addresses
   private**. Copy the `…@users.noreply.github.com` address shown there. Every
   commit permanently shows its author's name and address to everyone.
2. In the project folder, create the repository and the first commit:

       git init -b main
       git config user.name "sambrim"
       git config user.email "YOUR-NOREPLY-ADDRESS"
       git add .
       git status
       git commit -m "First public version"

   Check the list from `git status` before committing. `target/` and `dist/`
   must not be in it.
3. Create an empty repository named `endpoint` at <https://github.com/new>,
   without a README, licence or `.gitignore`. Then upload:

       git remote add origin https://github.com/sambrim/endpoint.git
       git push -u origin main

4. Wait for the check under **Actions** to succeed.
5. Under **Settings → Security**, turn on **Private vulnerability reporting**
   and **Dependabot alerts**. `SECURITY.md` links to the former.

If the repository gets another name or owner, search the project for `sambrim`
and change every match before the first release. The app ID should then stay the
same forever.

## Every release

1. Update `version` in `Cargo.toml` and run `cargo check`, which updates `Cargo.lock`.
2. Add the version and date to `CHANGELOG.md` and `data/app.metainfo.xml.in`,
   and change the file name under "Install" in `README.md`.
3. Run `cargo test`, then the tests that need internet: `cargo test -- --ignored`.
4. Commit and push, and wait for the check to succeed.
5. Tag it, with the version from step 1:

       git tag v0.1.0
       git push origin v0.1.0

6. GitHub builds the files and prepares a **draft** under **Releases**. Install
   its `.deb`, try the program, and then publish the draft.

`scripts/package.sh` builds the same kind of files in `dist/` on your own
computer. Publish the ones from GitHub: they are built on Ubuntu 24.04, so they
also work on older systems than yours.
