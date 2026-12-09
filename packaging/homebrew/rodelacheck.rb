# Template: packaging/homebrew/render.sh fills __VERSION__ and the SHA256 placeholders.
class Rodelacheck < Formula
  desc "Escáner de preparación post-cuántica para repositorios y cadenas de suministro Linux"
  homepage "https://github.com/rodela-ai/rodelacheck"
  version "0.1.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/rodela-ai/rodelacheck/releases/download/v0.1.0/rodelacheck_0.1.0_darwin_arm64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_DARWIN_ARM64"
    else
      url "https://github.com/rodela-ai/rodelacheck/releases/download/v0.1.0/rodelacheck_0.1.0_darwin_amd64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_DARWIN_AMD64"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rodela-ai/rodelacheck/releases/download/v0.1.0/rodelacheck_0.1.0_linux_arm64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_ARM64"
    else
      url "https://github.com/rodela-ai/rodelacheck/releases/download/v0.1.0/rodelacheck_0.1.0_linux_amd64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_AMD64"
    end
  end

  depends_on "git"

  livecheck do
    url :stable
    strategy :github_latest
  end

  def install
    bin.install "rodelacheck"
  end

  test do
    assert_match "rodelacheck", shell_output("#{bin}/rodelacheck version")
  end
end
