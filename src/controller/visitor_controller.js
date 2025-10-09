import forensicService from "../services/forensic_service.js";

class VisitorController {
  /**
   * Track visitor for forensic purposes
   */
  async trackVisitor(req, res) {
    try {
      // Collect forensic data
      const forensicData = await forensicService.collectForensicData(req);

      // Store in database (fire and forget for performance)
      forensicService.storeForensicData(forensicData).catch((err) => {
        console.error("Failed to store forensic data:", err);
      });

      // Return minimal response (don't reveal what we collected)
      res.status(200).json({
        success: true,
        timestamp: new Date().toISOString(),
      });
    } catch (error) {
      console.error("Error in trackVisitor:", error);

      // Generic error response (don't leak internal details)
      res.status(500).json({
        success: false,
        message: "Request processed",
      });
    }
  }
}

export default new VisitorController();
