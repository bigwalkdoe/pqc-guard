class PqcGuard < Formula
  desc "Deterministic post-quantum cryptography scanner"
  homepage "https://github.com/bigwalkdoe/pqc-guard"
  version "0.1.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/bigwalkdoe/pqc-guard/releases/download/v#{version}/pqc-guard-aarch64-apple-darwin.tar.gz"
    else
      url "https://github.com/bigwalkdoe/pqc-guard/releases/download/v#{version}/pqc-guard-x86_64-apple-darwin.tar.gz"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/bigwalkdoe/pqc-guard/releases/download/v#{version}/pqc-guard-aarch64-unknown-linux-gnu.tar.gz"
    else
      url "https://github.com/bigwalkdoe/pqc-guard/releases/download/v#{version}/pqc-guard-x86_64-unknown-linux-gnu.tar.gz"
    end
  end

  def install
    bin.install "pqc-guard"
  end

  test do
    system "#{bin}/pqc-guard", "--version"
  end
end
