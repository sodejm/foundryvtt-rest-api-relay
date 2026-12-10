# frozen_string_literal: true

require "base64"
require "digest"
require "json"
require "open3"
require "uri"
require "yaml"

ROOT = File.expand_path("..", __dir__)
SBOM = File.join(ROOT, "sbom.cdx.json")
PNPM_ROOTS = [".", "docs", "frontend"].freeze
DEPENDENCY_SECTIONS = %w[dependencies devDependencies optionalDependencies].freeze
INPUT_NAMES = %w[package.json pnpm-lock.yaml pnpm-workspace.yaml go.mod go.sum].freeze
OTHER_NODE_LOCKS = %w[npm-shrinkwrap.json package-lock.json yarn.lock bun.lock bun.lockb].freeze
PROPERTY_PREFIX = "foundry-relay"
PACKAGE_KEY = /\A((?:@[^@\/]+\/)?[^@\/]+)@(\d[^()\s]*)\z/

def input(path, fingerprints)
  contents = File.binread(File.join(ROOT, path))
  fingerprints[path] = Digest::SHA256.hexdigest(contents)
  contents
end

def property(key, value)
  { "name" => "#{PROPERTY_PREFIX}:#{key}", "value" => value }
end

def component(ecosystem, qualified_name, version)
  segments = qualified_name.split("/")
  name = segments.pop
  purl_segments = ecosystem == "golang" ? qualified_name.downcase.split("/") : qualified_name.split("/")
  path = purl_segments.map { |segment| escape_purl(segment) }.join("/")
  purl = "pkg:#{ecosystem}/#{path}@#{escape_purl(version)}"
  item = { "type" => "library", "bom-ref" => purl, "name" => name, "version" => version, "purl" => purl }
  item["group"] = segments.join("/") unless segments.empty?
  item
end

def escape_purl(value)
  URI::DEFAULT_PARSER.escape(value, /[^A-Za-z0-9._~-]/)
end

def add_component(components, item, source)
  purl = item.fetch("purl")
  existing = components[purl] ||= item
  properties = existing.delete("properties") || []
  raise "conflicting package metadata for #{purl}" unless existing == item

  source_property = property("source", source)
  properties << source_property unless properties.include?(source_property)
  existing["properties"] = properties
end

def pnpm_documents(contents, source)
  documents = contents.split(/^---[ \t]*\r?\n/).reject(&:empty?).map { |document| YAML.safe_load(document) }
  unless documents.length == 2 && documents.all? { |document| document.fetch("lockfileVersion") == "9.0" }
    raise "#{source} must use pnpm's two-document lockfile version 9.0"
  end

  documents
end

def pnpm_snapshot_key(name, version)
  # Aliases in pnpm snapshots specify the actual package name with the version.
  PACKAGE_KEY.match?(version.split("(", 2).first) ? version : "#{name}@#{version}"
end

def pnpm_dependency_map(snapshot)
  %w[dependencies optionalDependencies].flat_map do |section|
    snapshot.fetch(section, {}).map { |name, version| pnpm_snapshot_key(name, version) }
  end
end

def read_pnpm_lock(document, expected, source, components)
  importers = document.fetch("importers")
  raise "#{source} must include only the root importer" unless importers.keys == ["."]

  importer = importers.fetch(".")
  snapshots = document.fetch("snapshots", {})
  packages = document.fetch("packages", {})
  unless (importer.keys - expected.keys).empty?
    raise "#{source} has unsupported importer sections"
  end

  roots = expected.flat_map do |section, dependencies|
    locked = importer.fetch(section, {})
    if locked.transform_values { |entry| entry.fetch("specifier") } != dependencies
      raise "#{source} disagrees with declared #{section}"
    end
    locked.map { |name, entry| pnpm_snapshot_key(name, entry.fetch("version")) }
  end

  reachable = {}
  pending = roots
  until pending.empty?
    key = pending.pop
    next if reachable[key]

    snapshot = snapshots.fetch(key) { raise "#{source} is missing snapshot #{key}" }
    reachable[key] = true
    pending.concat(pnpm_dependency_map(snapshot))
  end

  reachable_packages = reachable.keys.map { |key| key.split("(", 2).first }.uniq
  unless reachable.keys.sort == snapshots.keys.sort && reachable_packages.sort == packages.keys.sort
    raise "#{source} has packages or snapshots outside the declared dependency graph"
  end

  packages.each do |key, package|
    match = PACKAGE_KEY.match(key) or raise "#{source} has unsupported package #{key}"
    integrity = package.fetch("resolution").fetch("integrity")
    unless integrity.start_with?("sha512-")
      raise "#{source} has unsupported integrity for #{key}"
    end
    hash = Base64.strict_decode64(integrity.delete_prefix("sha512-"))
    raise "#{source} has invalid SHA-512 integrity for #{key}" unless hash.bytesize == 64

    item = component("npm", match[1], match[2])
    item["hashes"] = [{ "alg" => "SHA-512", "content" => hash.unpack1("H*") }]
    add_component(components, item, source)
  end
end

def add_pnpm_packages(components, fingerprints)
  PNPM_ROOTS.each do |directory|
    manifest_path = File.join(directory, "package.json").delete_prefix("./")
    lock_path = File.join(directory, "pnpm-lock.yaml").delete_prefix("./")
    workspace_path = File.join(directory, "pnpm-workspace.yaml").delete_prefix("./")

    manifest = JSON.parse(File.binread(File.join(ROOT, manifest_path)))
    manifest.delete("version")
    fingerprints[manifest_path] = Digest::SHA256.hexdigest(JSON.generate(manifest))
    workspace = YAML.safe_load(input(workspace_path, fingerprints))
    manager = /\Apnpm@(\d+\.\d+\.\d+)\z/.match(manifest.fetch("packageManager"))
    raise "#{manifest_path} needs a pinned pnpm version" unless manager

    bootstrap_lock, project_lock = pnpm_documents(input(lock_path, fingerprints), lock_path)
    bootstrap = {
      "configDependencies" => workspace.fetch("configDependencies", {}),
      "packageManagerDependencies" => { "pnpm" => manager[1] }
    }
    project = DEPENDENCY_SECTIONS.to_h { |section| [section, manifest.fetch(section, {})] }
    read_pnpm_lock(bootstrap_lock, bootstrap, lock_path, components)
    read_pnpm_lock(project_lock, project, lock_path, components)
  end
end

def add_go_modules(components, fingerprints)
  mod_path = "go-relay/go.mod"
  input(mod_path, fingerprints)
  input("go-relay/go.sum", fingerprints)
  output, error, status = Open3.capture3(
    { "GOWORK" => "off", "GOTOOLCHAIN" => "local" },
    "go", "list", "-mod=readonly", "-m",
    "-f", "{{.Main}}\t{{.Path}}\t{{.Version}}\t{{with .Replace}}{{.Path}}{{end}}", "all",
    chdir: File.join(ROOT, "go-relay")
  )
  raise "go list failed: #{error.strip}" unless status.success?

  output.each_line do |line|
    main, path, version, replacement = line.chomp.split("\t", -1)
    next if main == "true"

    unless main == "false" && !path.empty? && !version.empty? && replacement == ""
      raise "Go dependency #{path} must have a version with no replacement"
    end

    add_component(components, component("golang", path, version), mod_path)
  end
end

def check_tracked_inputs(fingerprints)
  output, error, status = Open3.capture3(
    "git", "ls-files", "-z", "--", *INPUT_NAMES, *OTHER_NODE_LOCKS,
    *(INPUT_NAMES + OTHER_NODE_LOCKS).map { |name| "**/#{name}" }, chdir: ROOT
  )
  raise "git ls-files failed: #{error.strip}" unless status.success?

  unhandled = output.split("\0") - fingerprints.keys
  unless unhandled.empty?
    raise "dependency inputs need inventory coverage: #{unhandled.join(', ')}"
  end
end

def inventory
  components = {}
  fingerprints = {}
  add_pnpm_packages(components, fingerprints)
  add_go_modules(components, fingerprints)
  check_tracked_inputs(fingerprints)
  {
    "$schema" => "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "bomFormat" => "CycloneDX",
    "specVersion" => "1.6",
    "version" => 1,
    "metadata" => {
      "component" => { "type" => "application", "name" => "foundryvtt-rest-api-relay" },
      "properties" => fingerprints.sort.map { |path, hash| property("sha256:#{path}", hash) }
    },
    "components" => components.sort.map(&:last)
  }
end

begin
  abort "Usage: ruby scripts/sbom.rb [--check]" unless [[], ["--check"]].include?(ARGV)

  generated = "#{JSON.pretty_generate(inventory)}\n"
  if ARGV == ["--check"]
    unless File.file?(SBOM) && File.binread(SBOM) == generated
      abort "sbom.cdx.json is missing or stale. Run ruby scripts/sbom.rb and commit the result."
    end
    puts "CycloneDX SBOM is up to date."
  else
    File.binwrite(SBOM, generated)
  end
rescue KeyError, SystemCallError, ArgumentError, JSON::ParserError, Psych::Exception, RuntimeError => error
  abort "Could not generate CycloneDX SBOM: #{error.message}"
end
