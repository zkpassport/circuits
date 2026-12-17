import { CompiledCircuit, InputMap, Noir } from "@noir-lang/noir_js"
import { Barretenberg, UltraHonkBackend } from "@aztec-foundation/bb.js"
import fs from "fs"
import path from "path"
import os from "os"
import { exec } from "child_process"
import { promisify } from "util"
import { getNumberOfPublicInputs, getProofData, ProofData } from "@zkpassport/utils"

const BB_THREADS = 8

const execAsync = promisify(exec)
const writeFileAsync = promisify(fs.writeFile)

export class Circuit {
  private manifest: CompiledCircuit
  private name: string
  private api?: Barretenberg
  public backend?: UltraHonkBackend
  public noir?: Noir

  constructor(manifest: CompiledCircuit, name: string) {
    this.manifest = manifest
    this.name = name
  }

  private async initNoir() {
    if (!this.noir) {
      this.noir = new Noir(this.manifest)
      if (!this.noir) throw new Error("Error initializing noir")
    }
  }

  private async initBackend() {
    if (!this.backend) {
      this.api = await Barretenberg.new({ threads: BB_THREADS })
      this.backend = new UltraHonkBackend(this.manifest.bytecode, this.api)
      if (!this.backend) throw new Error("Error initializing backend")
    }
  }

  async init(recursive: boolean = false) {
    await this.initBackend()
    await this.initNoir()
  }

  async destroy() {
    if (!this.api) return
    await this.api.destroy()
    this.api = undefined
    this.backend = undefined
  }

  async solve(inputs: InputMap, recursive: boolean = false): Promise<Uint8Array> {
    this.checkInputs(inputs)
    await this.initNoir()
    const { witness } = await this.noir!.execute(inputs)
    if (!witness) throw new Error("Error solving witness")
    return witness
  }

  async prove(
    inputs: InputMap,
    options?: {
      witness?: Uint8Array
      recursive?: boolean
      useCli?: boolean
      circuitName?: string
      // Should only be used with the outer proof optimised for EVM verification
      // The subproofs must always use Poseidon2 and be recursively verifiable
      evm?: boolean
      disableZK?: boolean
    },
  ): Promise<ProofData> {
    this.checkInputs(inputs)
    const witness = options?.witness ?? (await this.solve(inputs, options?.recursive ?? false))
    let proof: ProofData
    if (options?.useCli) {
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "prover-"))
      const witnessPath = path.join(tempDir, "witness.gz")
      const circuitPath = path.join(tempDir, "circuit.json")
      const proofPath = path.join(tempDir, "proof")
      const publicInputsPath = path.join(tempDir, "public_inputs")
      const vkeyPath = path.join(tempDir, "vkey")

      await writeFileAsync(witnessPath, witness)
      await writeFileAsync(circuitPath, JSON.stringify(this.manifest))

      // Generate VK - TODO: getVerificationKey can be configured to not deleted the file it wrote
      const { vkeyBytes } = await this.getVerificationKey({
        evm: options?.evm ?? false,
      })
      await writeFileAsync(vkeyPath, vkeyBytes)

      // Generate proof
      const verifierTarget = `${options?.evm ? "evm" : "noir-recursive"}${options?.disableZK ? "-no-zk" : ""}`
      const proveCommand = `bb prove -t ${verifierTarget} \
        -b ${circuitPath} \
        -w ${witnessPath} \
        -k ${vkeyPath} \
        -o ${tempDir}
      `

      await execAsync(proveCommand, {
        cwd: tempDir,
      })

      // Check if proof file was created
      if (!fs.existsSync(proofPath)) {
        throw new Error("Proof file was not created")
      }
      // Read the proof and public inputs files and encode as hex
      const proofHex = fs.readFileSync(proofPath).toString("hex")
      const publicInputs = fs.readFileSync(publicInputsPath).toString("hex")
      proof = {
        proof: proofHex.match(/.{1,64}/g)?.map((x) => `0x${x}`) ?? [],
        publicInputs: publicInputs.match(/.{1,64}/g)?.map((x) => `0x${x}`) ?? [],
      }
    } else {
      await this.initBackend()
      if (options?.recursive) {
        //proof = await this.backend!.generateProofForRecursiveAggregation(witness)
        throw new Error("Recursive proof not supported")
      } else {
        const result = await this.backend!.generateProof(witness, {
          keccak: (options && options.evm) ?? false,
        })
        proof = {
          proof: getProofData(Buffer.from(result.proof).toString("hex"), 0).proof,
          publicInputs: result.publicInputs,
        }
      }
    }
    return proof
  }

  async verify(proof: ProofData, recursive: boolean = false, evm: boolean = false) {
    await this.init(recursive)
    if (!this.backend) throw new Error("Backend not initialized")
    const proofData = {
      proof: Buffer.from(proof.proof.map((x) => x.replace(/^0x/, "")).join(""), "hex"),
      publicInputs: proof.publicInputs,
    }
    return await this.backend.verifyProof(proofData, {
      keccak: evm,
    })
  }

  async getVerificationKey(options?: { evm?: boolean }) {
    const evm = options?.evm ?? false
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "vkey-"))
    const circuitPath = path.join(tempDir, "circuit.json")
    const vkeyPath = path.join(tempDir, "vkey")

    try {
      // Write circuit manifest to temp file
      await writeFileAsync(circuitPath, JSON.stringify(this.manifest))

      // Create vkey directory`
      fs.mkdirSync(vkeyPath, { recursive: true })

      // Run bb write_vk command
      const writeVkCommand = `bb write_vk -t ${evm ? "evm" : "noir-recursive"} \
        -b "${circuitPath}" \
        -o "${vkeyPath}"
      `

      await execAsync(writeVkCommand, {
        cwd: tempDir,
      })

      // Check if vkey file was created
      const vkeyFilePath = path.join(vkeyPath, "vk")
      if (!fs.existsSync(vkeyFilePath)) {
        throw new Error("Verification key file was not created")
      }

      // Read the verification key file
      const vkeyBytes = fs.readFileSync(vkeyFilePath)
      const vkeyFields = Buffer.from(vkeyBytes).toString("hex").match(/.{1,64}/g)?.map((x) => `0x${x}`) ?? []

      // Clean up temp files
      fs.rmSync(tempDir, { recursive: true, force: true })

      return { vkeyBytes, vkeyFields }
    } catch (error) {
      // Clean up temp files on error
      fs.rmSync(tempDir, { recursive: true, force: true })
      throw error
    }
  }

  static from(fileName: string): Circuit {
    if (!path) throw new Error("Path is not available in this environment")
    const isFullPath = path.isAbsolute(fileName) || fileName.includes("/")
    const circuitPath = isFullPath ? fileName : path.resolve(`target/${fileName}.json`)
    try {
      if (!fs) throw new Error("Read file sync is not available in this environment")
      const manifest = JSON.parse(fs.readFileSync(circuitPath, "utf-8"))
      const name = path.basename(fileName, ".json")
      return new Circuit(manifest, name)
    } catch (error) {
      if (error instanceof Error && error.name === "ENOENT") {
        throw new Error(`No such file: target/${fileName}.json`)
      }
      throw error
    }
  }

  getName(): string {
    return this.name
  }

  private checkInputs(inputs: InputMap): void {
    const checkForBigInt = (obj: any): boolean => {
      if (typeof obj === "bigint") {
        return true
      }
      if (typeof obj === "object" && obj !== null) {
        if (Array.isArray(obj)) {
          return obj.some((item) => checkForBigInt(item))
        } else {
          return Object.values(obj).some((value) => checkForBigInt(value))
        }
      }
      return false
    }
    if (checkForBigInt(inputs)) {
      console.warn("WARNING: BigInt values detected in inputs. This may cause issues.")
    }
  }
}
