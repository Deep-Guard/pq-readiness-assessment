import { verifyMessage } from "ethers";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";

export function who(msg: string, sig: string) {
  return verifyMessage(msg, sig);
}
