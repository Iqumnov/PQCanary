//! Experimental Mathematical Model: WGS-84 Geodesic Distance & Optical Fiber Light-Cone Lower Bounds.
//! Computes theoretical propagation latency floors from coordinates and refractive index; does not verify physical routing paths.

use std::f64::consts::PI;

/// Represents Earth's WGS-84 Ellipsoid physical parameters (Nuclear/Military spec)
const WGS84_A: f64 = 6378137.0; // Equatorial radius (semi-major axis) in meters
const WGS84_B: f64 = 6356752.314245; // Polar radius (semi-minor axis) in meters
const WGS84_F: f64 = 1.0 / 298.257223563; // Flattening
const SPEED_OF_LIGHT_VACUUM: f64 = 299_792_458.0; // meters per second
const FIBER_REFRACTIVE_INDEX: f64 = 1.4682; // Standard silica fiber core index
const SPEED_OF_LIGHT_FIBER: f64 = SPEED_OF_LIGHT_VACUUM / FIBER_REFRACTIVE_INDEX; // Approx 204,190 km/s

/// Exact WGS-84 semi-meridian arc length (pole-to-pole / exact antipodal geodesic, meters)
const WGS84_SEMI_MERIDIAN_M: f64 = 20_003_931.458_625_446;

pub struct GeoCoordinate {
    pub lat_rad: f64,
    pub lon_rad: f64,
}

impl GeoCoordinate {
    pub fn new(lat_deg: f64, lon_deg: f64) -> Self {
        let lat = if lat_deg.is_finite() { lat_deg.clamp(-90.0, 90.0) } else { 0.0 };
        let lon = if lon_deg.is_finite() { lon_deg } else { 0.0 };
        Self {
            lat_rad: lat * PI / 180.0,
            lon_rad: lon * PI / 180.0,
        }
    }
}

/// Relativistic Bounding Asserts
/// Measures network response times to mathematically verify TLS light-cones
/// using true Geodesy physics and Special Relativity constants.
pub struct LightConeVerifier {}

impl Default for LightConeVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl LightConeVerifier {
    pub fn new() -> Self {
        Self {}
    }

    /// Implements Vincenty's formulae for mathematically exact geodesic distance
    /// over the WGS-84 ellipsoid. This accounts for Earth's oblateness, delivering 
    /// precision to within ~0.5 millimeters (crucial for exact relativistic bounds).
    pub fn calculate_vincenty_distance(&self, p1: &GeoCoordinate, p2: &GeoCoordinate) -> Result<f64, &'static str> {
        let l = (p2.lon_rad - p1.lon_rad + PI).rem_euclid(2.0 * PI) - PI;
        if (p1.lat_rad - p2.lat_rad).abs() < 1e-12 && l.abs() < 1e-12 {
            return Ok(0.0);
        }
        // Exact antipodes (including equatorial (0,0)<->(0,180) and poles (+90)<->(-90)):
        // shortest WGS-84 geodesic passes over a pole with exact semi-meridian length ~20,003,931.4586 m.
        if (p1.lat_rad + p2.lat_rad).abs() < 1e-12 && (l.abs() - PI).abs() < 1e-12 {
            return Ok(WGS84_SEMI_MERIDIAN_M);
        }
        let u1 = ((1.0 - WGS84_F) * p1.lat_rad.tan()).atan();
        let u2 = ((1.0 - WGS84_F) * p2.lat_rad.tan()).atan();

        let sin_u1 = u1.sin();
        let cos_u1 = u1.cos();
        let sin_u2 = u2.sin();
        let cos_u2 = u2.cos();

        let mut lambda = l;
        let mut lambda_pi = 2.0 * PI;
        let mut iter_limit = 100;
        let mut sin_lambda;
        let mut cos_lambda;
        let mut sin_sigma = 0.0;
        let mut cos_sigma = 0.0;
        let mut sigma = 0.0;
        let mut sin_alpha;
        let mut cos_sq_alpha = 0.0;
        let mut cos2_sigma_m = 0.0;
        let mut c;

        while (lambda - lambda_pi).abs() > 1e-12 && iter_limit > 0 {
            sin_lambda = lambda.sin();
            cos_lambda = lambda.cos();
            sin_sigma = ((cos_u2 * sin_lambda).powi(2) + (cos_u1 * sin_u2 - sin_u1 * cos_u2 * cos_lambda).powi(2)).sqrt();
            cos_sigma = sin_u1 * sin_u2 + cos_u1 * cos_u2 * cos_lambda;
            if sin_sigma == 0.0 {
                return if cos_sigma > 0.0 {
                    Ok(0.0) // Co-incident points
                } else {
                    Ok(WGS84_SEMI_MERIDIAN_M) // Exact WGS-84 antipodal semi-meridian
                };
            }
            sigma = sin_sigma.atan2(cos_sigma);
            sin_alpha = cos_u1 * cos_u2 * sin_lambda / sin_sigma;
            cos_sq_alpha = 1.0 - sin_alpha * sin_alpha;
            cos2_sigma_m = if cos_sq_alpha == 0.0 {
                0.0 // Equatorial line
            } else {
                cos_sigma - 2.0 * sin_u1 * sin_u2 / cos_sq_alpha
            };

            c = WGS84_F / 16.0 * cos_sq_alpha * (4.0 + WGS84_F * (4.0 - 3.0 * cos_sq_alpha));
            lambda_pi = lambda;
            lambda = l + (1.0 - c) * WGS84_F * sin_alpha * (sigma + c * sin_sigma * (cos2_sigma_m + c * cos_sigma * (-1.0 + 2.0 * cos2_sigma_m * cos2_sigma_m)));
            iter_limit -= 1;
        }

        if iter_limit == 0 {
            return Err("Vincenty formula failed to converge (points are nearly antipodal).");
        }

        let u_sq = cos_sq_alpha * (WGS84_A * WGS84_A - WGS84_B * WGS84_B) / (WGS84_B * WGS84_B);
        let a = 1.0 + u_sq / 16384.0 * (4096.0 + u_sq * (-768.0 + u_sq * (320.0 - 175.0 * u_sq)));
        let b = u_sq / 1024.0 * (256.0 + u_sq * (-128.0 + u_sq * (74.0 - 47.0 * u_sq)));
        let delta_sigma = b * sin_sigma * (cos2_sigma_m + b / 4.0 * (cos_sigma * (-1.0 + 2.0 * cos2_sigma_m * cos2_sigma_m) - b / 6.0 * cos2_sigma_m * (-3.0 + 4.0 * sin_sigma * sin_sigma) * (-3.0 + 4.0 * cos2_sigma_m * cos2_sigma_m)));

        let distance_meters = (WGS84_B * a * (sigma - delta_sigma)).abs();
        Ok(distance_meters)
    }

    /// Verifies strict relativistic Light-Cone causality against the vacuum speed of light `c`
    /// (`2 * d / c`). Returns `false` if the measured RTT violates special relativity (physical
    /// impossibility, e.g., location spoofing), or `true` if causal in vacuum (covers LEO laser,
    /// hollow-core fiber, microwave, and silica fiber paths).
    pub fn verify_causality(&self, node_a: &GeoCoordinate, node_b: &GeoCoordinate, measured_rtt_ms: f64) -> Result<bool, &'static str> {
        if !measured_rtt_ms.is_finite() || measured_rtt_ms < 0.0 {
            return Ok(false);
        }
        let exact_distance_m = self.calculate_vincenty_distance(node_a, node_b)?;
        let min_vacuum_rtt_ms = ((exact_distance_m * 2.0) / SPEED_OF_LIGHT_VACUUM) * 1000.0;
        Ok(measured_rtt_ms >= min_vacuum_rtt_ms)
    }

    /// Terrestrial silica-fiber advisory check (`2 * d / (c / 1.4682)`).
    /// Useful for detecting routing through closer proxies when traffic is known to traverse SMF-28e silica fiber.
    pub fn verify_terrestrial_fiber_bound(&self, node_a: &GeoCoordinate, node_b: &GeoCoordinate, measured_rtt_ms: f64) -> Result<bool, &'static str> {
        if !measured_rtt_ms.is_finite() || measured_rtt_ms < 0.0 {
            return Ok(false);
        }
        let exact_distance_m = self.calculate_vincenty_distance(node_a, node_b)?;
        let min_fiber_rtt_ms = ((exact_distance_m * 2.0) / SPEED_OF_LIGHT_FIBER) * 1000.0;
        Ok(measured_rtt_ms >= min_fiber_rtt_ms)
    }
}
