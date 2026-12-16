// pdfmake ships no types for its browser build; the export code uses it through the narrow interface of
// finding-report-pdf-core.mjs only.
declare module "pdfmake/build/pdfmake" {
  const pdfMake: unknown;
  export default pdfMake;
}
