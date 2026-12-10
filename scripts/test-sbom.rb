# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"
require "rbconfig"
require "tmpdir"

def verify(directory, *args, expected: nil)
  output, status = Open3.capture2e(RbConfig.ruby, "scripts/sbom.rb", *args, chdir: directory)
  if expected
    raise "Expected rejection #{expected.inspect}, got #{output}" if status.success? || !output.include?(expected)
  else
    raise "Expected success, got #{output}" unless status.success?
  end
end

def git(directory, *args)
  output, status = Open3.capture2e("git", *args, chdir: directory)
  raise "git #{args.join(' ')} failed: #{output}" unless status.success?
end

root = File.expand_path("..", __dir__)
Dir.mktmpdir("foundry-relay-sbom") do |directory|
  inputs = %w[sbom.cdx.json scripts/sbom.rb go-relay/go.mod go-relay/go.sum]
  inputs.concat([".", "frontend", "docs"].product(%w[package.json pnpm-lock.yaml pnpm-workspace.yaml]).map do |subdir, file|
    File.join(subdir, file)
  end)
  inputs.each do |file|
    target = File.join(directory, file)
    FileUtils.mkdir_p(File.dirname(target))
    FileUtils.cp(File.join(root, file), target)
  end
  git(directory, "init", "--quiet")
  git(directory, "add", "--", *inputs)

  sbom = File.join(directory, "sbom.cdx.json")
  bom = JSON.parse(File.read(sbom))
  raise "Expected CycloneDX 1.6" unless bom.values_at("bomFormat", "specVersion") == ["CycloneDX", "1.6"]

  components = bom.fetch("components").to_h { |item| [item.fetch("purl"), item] }
  raise "Duplicated package URLs" unless components.size == bom.fetch("components").size
  expected_packages = %w[
    pkg:golang/github.com/go-chi/chi/v5@
    pkg:npm/jest@
    pkg:npm/astro@
    pkg:npm/%40docusaurus/core@
    pkg:npm/pnpm@
    pkg:npm/%40pnpm/exe.linux-x64@
    pkg:npm/wrap-ansi@7.0.0
  ]
  expected_packages.each do |prefix|
    raise "Missing #{prefix} in inventory" unless components.keys.any? { |purl| purl.start_with?(prefix) }
  end

  verify(directory, "--check")
  File.delete(sbom)
  verify(directory, "--check", expected: "missing or stale")
  verify(directory)
  verify(directory, "--check")

  manifest_path = File.join(directory, "frontend", "package.json")
  manifest = JSON.parse(File.read(manifest_path))
  manifest["version"] = "999.0.0"
  File.write(manifest_path, JSON.generate(manifest))
  verify(directory, "--check")

  workspace_path = File.join(directory, "pnpm-workspace.yaml")
  original_workspace = File.read(workspace_path)
  File.write(workspace_path, "#{original_workspace}\n# Changed workspace input.\n")
  verify(directory, "--check", expected: "missing or stale")
  File.write(workspace_path, original_workspace)

  undeclared_lock = File.join(directory, "frontend", "yarn.lock")
  File.write(undeclared_lock, "")
  git(directory, "add", "frontend/yarn.lock")
  verify(directory, expected: "dependency inputs need inventory coverage: frontend/yarn.lock")
  git(directory, "rm", "--force", "frontend/yarn.lock")

  manifest.fetch("dependencies")["astro"] = "99.0.0"
  File.write(manifest_path, JSON.generate(manifest))
  verify(directory, expected: "frontend/pnpm-lock.yaml disagrees with declared dependencies")

  lock_path = File.join(directory, "docs", "pnpm-lock.yaml")
  File.delete(lock_path)
  verify(directory, expected: "docs/pnpm-lock.yaml")
end

puts "CycloneDX SBOM tests passed."
