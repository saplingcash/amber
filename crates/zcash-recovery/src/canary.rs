//! The canary trigger (DESIGN.md section 9.2).
//!
//! A canary is a scalar `x` with `[x] G = P` for a nothing-up-my-sleeve point
//! `P` obtained by hashing to the curve. Nobody knows `x` for such a point,
//! so a valid canary shows that discrete logarithms on that curve have been
//! broken.

use group::{Group, GroupEncoding};
use k256::elliptic_curve::hash2curve::{ExpandMsgXmd, GroupDigest};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField as _;
use pasta_curves::arithmetic::CurveExt;
use pasta_curves::{pallas, vesta};
use sha2::Sha256;

use crate::Error;

/// The domain string from which canary points are derived.
pub const CANARY_MESSAGE: &[u8] = b"Zcash quantum canary v1";
/// Domain separation tag for hashing to secp256k1 (RFC 9380 style).
pub const SECP256K1_DST: &[u8] = b"Zcash-QuantumCanary-V1-secp256k1_XMD:SHA-256_SSWU_RO_";
/// Domain for hashing to Pallas and Vesta with pasta_curves' hash_to_curve.
pub const PALLAS_DOMAIN: &str = "z.cash:QuantumCanary";

/// A curve on which a canary can be shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum CanaryCurve {
    /// secp256k1 (transparent ECDSA).
    Secp256k1,
    /// Pallas (Orchard and Ironwood keys and commitments).
    Pallas,
    /// Vesta (the Halo 2 proof system used by Orchard and Ironwood).
    Vesta,
}

/// The canary point for a curve, as a compressed encoding.
pub fn canary_point(curve: CanaryCurve) -> Vec<u8> {
    match curve {
        CanaryCurve::Secp256k1 => {
            let p = k256::Secp256k1::hash_from_bytes::<ExpandMsgXmd<Sha256>>(
                &[CANARY_MESSAGE],
                &[SECP256K1_DST],
            )
            .expect("hash to curve");
            p.to_affine().to_encoded_point(true).as_bytes().to_vec()
        }
        CanaryCurve::Pallas => {
            let p = pallas::Point::hash_to_curve(PALLAS_DOMAIN)(CANARY_MESSAGE);
            p.to_bytes().to_vec()
        }
        CanaryCurve::Vesta => {
            let p = vesta::Point::hash_to_curve(PALLAS_DOMAIN)(CANARY_MESSAGE);
            p.to_bytes().to_vec()
        }
    }
}

/// `[x] G` for the curve's standard generator, as a compressed encoding.
pub fn generator_times(curve: CanaryCurve, x: &[u8; 32]) -> Result<Vec<u8>, Error> {
    match curve {
        CanaryCurve::Secp256k1 => {
            let s = Option::<k256::Scalar>::from(k256::Scalar::from_repr((*x).into()))
                .ok_or(Error::InvalidKey)?;
            let p = k256::ProjectivePoint::GENERATOR * s;
            Ok(p.to_affine().to_encoded_point(true).as_bytes().to_vec())
        }
        CanaryCurve::Pallas => {
            let s =
                Option::<pallas::Scalar>::from(<pallas::Scalar as ff::PrimeField>::from_repr(*x))
                    .ok_or(Error::InvalidKey)?;
            Ok((pallas::Point::generator() * s).to_bytes().to_vec())
        }
        CanaryCurve::Vesta => {
            let s = Option::<vesta::Scalar>::from(<vesta::Scalar as ff::PrimeField>::from_repr(*x))
                .ok_or(Error::InvalidKey)?;
            Ok((vesta::Point::generator() * s).to_bytes().to_vec())
        }
    }
}

/// Checks a canary against a target point (the canary point on mainnet, or
/// a test point whose logarithm is known on a test network).
pub fn check_canary(curve: CanaryCurve, x: &[u8; 32], target: &[u8]) -> Result<(), Error> {
    if generator_times(curve, x)? == target {
        Ok(())
    } else {
        Err(Error::InvalidCanary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_points_are_stable_and_distinct_from_small_multiples() {
        for curve in [
            CanaryCurve::Secp256k1,
            CanaryCurve::Pallas,
            CanaryCurve::Vesta,
        ] {
            let p = canary_point(curve);
            assert_eq!(p, canary_point(curve));
            for k in 1u8..=16 {
                let mut x = [0u8; 32];
                match curve {
                    CanaryCurve::Secp256k1 => x[31] = k,
                    CanaryCurve::Pallas | CanaryCurve::Vesta => x[0] = k,
                }
                assert!(check_canary(curve, &x, &p).is_err());
            }
        }
    }

    #[test]
    fn a_known_logarithm_passes_against_its_own_point() {
        let mut x = [0u8; 32];
        x[31] = 42;
        let target = generator_times(CanaryCurve::Secp256k1, &x).unwrap();
        assert!(check_canary(CanaryCurve::Secp256k1, &x, &target).is_ok());
        let mut y = [0u8; 32];
        y[0] = 42;
        let target = generator_times(CanaryCurve::Pallas, &y).unwrap();
        assert!(check_canary(CanaryCurve::Pallas, &y, &target).is_ok());
    }
}
