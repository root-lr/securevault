# Homebrew formula template. Copy into your tap (github.com/root-lr/homebrew-tap)
# and fill VERSION and the sha256 values from SHA256SUMS at each release.
class Sv < Formula
  desc "Local-first encrypted secrets manager for developers"
  homepage "https://github.com/root-lr/securevault"
  version "VERSION"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/root-lr/securevault/releases/download/v#{version}/sv-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "SHA256_AARCH64_APPLE_DARWIN"
    end
    on_intel do
      url "https://github.com/root-lr/securevault/releases/download/v#{version}/sv-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "SHA256_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/root-lr/securevault/releases/download/v#{version}/sv-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "SHA256_AARCH64_LINUX"
    end
    on_intel do
      url "https://github.com/root-lr/securevault/releases/download/v#{version}/sv-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "SHA256_X86_64_LINUX"
    end
  end

  def install
    bin.install "sv"
    generate_completions_from_executable(bin/"sv", "completions")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/sv --version")
  end
end
