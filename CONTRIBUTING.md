# Contributing

Use Node 22 or newer. Run `npm install`, `npm run build`, `npm test` and `npm pack --dry-run` before submitting a change. Add contract tests for new adapters, include network and monetary-unit semantics, and avoid provider-specific runtime dependencies in the transport.

`src/core.ts` is identical in the six SDK repositories. Transport fixes must be applied and tested in all six until a shared core package is released. No packages are published automatically by CI.

## Copyright and contributions

PROXIMUS Research Labs Foundation maintains these SDKs. New eligible contributions follow LICENSE and LICENSING.md unless a separate written agreement applies. Earlier Apache grants remain effective. Submit only code you have the right to contribute. Contributors retain copyright in their contributions unless they sign a separate assignment.

## Licensing of new contributions

Read [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md) before contributing. By intentionally submitting an original contribution for inclusion, you grant the rights in the applicable repository license for that contribution, including its downstream permissions and restrictions. You retain copyright. Submit only material you have the authority to license on those terms. Identify third-party material and its license separately. Prior grants and previously submitted contributions are not changed by this notice.
