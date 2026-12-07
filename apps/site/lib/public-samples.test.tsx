/** improve-crypto-rule-accuracy 9.5 / 9.6 — public-repository samples carry attribution, the label stays
 * ahead of the first score, and the gallery copy names both fixtures and public repositories. */
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

import SampleDetailPage from "@/app/samples/[slug]/page";
import SamplesPage, { metadata } from "@/app/samples/page";
import { IdentityCard } from "@/components/identity-card";
import { publicSampleSource } from "@/lib/sample-source";
import { getSample, listSamples, slugFromFileName } from "@/lib/samples";

const SLUG = "juice-shop__juice-shop";
const sample = getSample(SLUG);

describe("public-repository sample attribution (9.5)", () => {
  it("derives the source from meta: repository, scanned commit and links", () => {
    expect(sample).not.toBeNull();
    const source = publicSampleSource(sample!.envelope.meta);
    expect(source).toMatchObject({ repo: "juice-shop/juice-shop", url: "https://github.com/juice-shop/juice-shop" });
    expect(source!.commit).toBe(sample!.envelope.meta.repoSha);
    expect(source!.commitShort).toBe(sample!.envelope.meta.repoSha.slice(0, 7));
    expect(source!.commitUrl).toBe(`https://github.com/juice-shop/juice-shop/commit/${sample!.envelope.meta.repoSha}`);
  });

  it("a synthetic fixture has no public source", () => {
    expect(publicSampleSource({ repoUrl: "file://maven-multi-module" })).toBeNull();
  });

  it("the file name yields a slug", () => {
    expect(slugFromFileName("juice-shop__juice-shop.json")).toBe(SLUG);
    expect(slugFromFileName("Juice__shop.json")).toBeNull();
  });

  it("the gallery row names the repository, links to it and shows the short commit, label first", () => {
    const html = renderToStaticMarkup(<SamplesPage />);
    const short = sample!.envelope.meta.repoSha.slice(0, 7);
    expect(html).toContain('href="https://github.com/juice-shop/juice-shop"');
    expect(html).toContain(`commit ${short}`);
    const row = html.slice(html.indexOf(`/samples/${SLUG}`));
    expect(html.lastIndexOf("illustrative sample", html.indexOf(`/samples/${SLUG}`))).toBeGreaterThan(-1);
    expect(row.indexOf(`commit ${short}`)).toBeGreaterThan(-1);
    // The score cell comes after the label and the source in the row.
    expect(html.indexOf("illustrative sample", html.lastIndexOf("<tr", html.indexOf(`/samples/${SLUG}`)))).toBeLessThan(
      html.indexOf(String(sample!.envelope.report.headline.score), html.indexOf(`/samples/${SLUG}`)),
    );
  });

  it("the identity card links the repository and the scanned commit, with the illustrative label before both", () => {
    const html = renderToStaticMarkup(<IdentityCard report={sample!.envelope.report} />);
    const short = sample!.envelope.meta.repoSha.slice(0, 7);
    expect(html).toContain('href="https://github.com/juice-shop/juice-shop"');
    expect(html).toContain(`commit ${short}`);
    expect(html).toContain("public repository juice-shop/juice-shop");
    expect(html).not.toMatch(/synthetic demo target/);
    expect(html.indexOf("Illustrative sample")).toBeLessThan(html.indexOf(`commit ${short}`));
    expect(html.indexOf("Illustrative sample")).toBeLessThan(html.indexOf('href="https://github.com/juice-shop/juice-shop"'));
  });

  it("the report page keeps the illustrative label ahead of the first score and the repository link", async () => {
    const html = renderToStaticMarkup(await SampleDetailPage({ params: Promise.resolve({ slug: SLUG }) }));
    const score = String(sample!.envelope.report.headline.score);
    expect(html).toContain("Illustrative sample");
    expect(html).toContain("public repository juice-shop/juice-shop");
    expect(html.indexOf("Illustrative sample")).toBeLessThan(html.indexOf(score));
    expect(html).not.toMatch(/checked-in synthetic fixture, not a customer scan/);
  });
});

describe("gallery copy names its real sources (9.6)", () => {
  it("page body says fixtures and public repositories, and every sample stays illustrative", () => {
    const html = renderToStaticMarkup(<SamplesPage />);
    expect(html).toMatch(/synthetic\s+fixtures and public repositories/);
    expect(html).not.toMatch(/real scans of checked-in\s+synthetic fixtures\.\s/);
    const labels = html.match(/illustrative sample/g) ?? [];
    expect(labels.length).toBeGreaterThanOrEqual(listSamples().length);
  });

  it("page metadata describes both sources", () => {
    expect(String(metadata.description)).toMatch(/synthetic fixtures and public repositories/);
    expect(String(metadata.description)).not.toMatch(/^Committed sealed envelopes from real scans of checked-in synthetic fixtures — /);
  });
});
